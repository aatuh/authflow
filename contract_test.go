package authflow_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aatuh/authflow"
)

func TestPublicContractEmailOTPAndStepUpContinuation(t *testing.T) {
	store := newContractStore()
	sender := &contractSender{}
	service, err := authflow.NewService(store, store, store, sender, authflow.Config{
		OTPSecret:           "test-secret",
		StepUpPolicy:        authflow.StaticPolicy{authflow.FactorEmailOTP, "totp"},
		StepUpContinuations: store,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	challenge, err := service.StartEmailOTP(context.Background(), "user@example.com")
	if err != nil {
		t.Fatalf("StartEmailOTP: %v", err)
	}
	_, err = service.VerifyEmailOTP(context.Background(), challenge.ID, sender.code)
	var stepUp authflow.StepUpRequiredError
	if !errors.As(err, &stepUp) {
		t.Fatalf("expected StepUpRequiredError, got %v", err)
	}

	result, err := service.CompleteStepUp(context.Background(), stepUp.ContinuationToken, []authflow.Factor{"totp"})
	if err != nil {
		t.Fatalf("CompleteStepUp: %v", err)
	}
	if result.Token == "" {
		t.Fatal("expected token")
	}
}

func TestPublicContractCustomPrimaryMethod(t *testing.T) {
	store := newContractStore()
	service, err := authflow.NewService(store, store, store, &contractSender{}, authflow.Config{OTPSecret: "test-secret"})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	method := authflow.PrimaryMethodFunc(func(context.Context, authflow.Credential) (authflow.Identity, []authflow.Factor, error) {
		return authflow.Identity{Provider: "magic_link", Subject: "user@example.com", Email: "user@example.com"}, []authflow.Factor{"magic_link"}, nil
	})

	result, err := service.LoginWithMethod(context.Background(), method, authflow.Credential{Value: "token"})
	if err != nil {
		t.Fatalf("LoginWithMethod: %v", err)
	}
	if result.User.Email != "user@example.com" {
		t.Fatalf("email = %q", result.User.Email)
	}
}

type contractSender struct {
	code string
}

func (s *contractSender) SendOTP(_ context.Context, _ string, code string, _ time.Time) error {
	s.code = code
	return nil
}

type contractStore struct {
	mu       sync.Mutex
	nextID   int64
	users    map[string]authflow.User
	identity map[string]authflow.User
	otps     map[string]authflow.OTPChallengeRecord
	stepUps  map[string]authflow.StepUpContinuationRecord
}

func newContractStore() *contractStore {
	return &contractStore{
		nextID:   1,
		users:    map[string]authflow.User{},
		identity: map[string]authflow.User{},
		otps:     map[string]authflow.OTPChallengeRecord{},
		stepUps:  map[string]authflow.StepUpContinuationRecord{},
	}
}

func (s *contractStore) FindUserByEmail(_ context.Context, email string) (authflow.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.users[email]
	if !ok {
		return authflow.User{}, authflow.ErrNotFound
	}
	return user, nil
}

func (s *contractStore) CreateUser(_ context.Context, email string) (authflow.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user := authflow.User{ID: s.nextID, Email: email, CreatedAt: time.Now().UTC()}
	s.nextID++
	s.users[email] = user
	return user, nil
}

func (s *contractStore) FindUserByIdentity(_ context.Context, provider string, subject string) (authflow.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.identity[provider+"|"+subject]
	if !ok {
		return authflow.User{}, authflow.ErrNotFound
	}
	return user, nil
}

func (s *contractStore) UpsertIdentity(_ context.Context, userID int64, identity authflow.Identity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, user := range s.users {
		if user.ID == userID {
			s.identity[identity.Provider+"|"+identity.Subject] = user
			return nil
		}
	}
	return authflow.ErrNotFound
}

func (s *contractStore) SaveOTPChallenge(_ context.Context, challenge authflow.OTPChallengeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.otps[challenge.ID] = challenge
	return nil
}

func (s *contractStore) VerifyOTPChallenge(_ context.Context, id string, codeHash string, now time.Time, maxAttempts int) (authflow.OTPChallengeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	challenge, ok := s.otps[id]
	if !ok {
		return authflow.OTPChallengeRecord{}, authflow.ErrNotFound
	}
	if challenge.ConsumedAt != nil {
		return authflow.OTPChallengeRecord{}, authflow.ErrChallengeConsumed
	}
	if !challenge.ExpiresAt.After(now) {
		return authflow.OTPChallengeRecord{}, authflow.ErrExpiredChallenge
	}
	if challenge.Attempts >= maxAttempts {
		return authflow.OTPChallengeRecord{}, authflow.ErrTooManyAttempts
	}
	if challenge.CodeHash != codeHash {
		challenge.Attempts++
		s.otps[id] = challenge
		return authflow.OTPChallengeRecord{}, authflow.ErrInvalidOTP
	}
	consumedAt := now
	challenge.ConsumedAt = &consumedAt
	s.otps[id] = challenge
	return challenge, nil
}

func (s *contractStore) SaveStepUpContinuation(_ context.Context, continuation authflow.StepUpContinuationRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stepUps[continuation.TokenHash] = continuation
	return nil
}

func (s *contractStore) ConsumeStepUpContinuation(_ context.Context, tokenHash string, now time.Time) (authflow.StepUpContinuationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	continuation, ok := s.stepUps[tokenHash]
	if !ok {
		return authflow.StepUpContinuationRecord{}, authflow.ErrNotFound
	}
	if continuation.ConsumedAt != nil {
		return authflow.StepUpContinuationRecord{}, authflow.ErrChallengeConsumed
	}
	if !continuation.ExpiresAt.After(now) {
		return authflow.StepUpContinuationRecord{}, authflow.ErrExpiredContinuation
	}
	consumedAt := now
	continuation.ConsumedAt = &consumedAt
	s.stepUps[tokenHash] = continuation
	return continuation, nil
}

func (s *contractStore) SaveSession(context.Context, authflow.SessionRecord) error {
	return nil
}
