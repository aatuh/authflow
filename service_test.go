package authflow

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestEmailOTPFlowCreatesUserIdentityAndSession(t *testing.T) {
	store := newMemoryAuthStore()
	sender := &captureSender{}
	now := time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)
	service, err := NewService(store, store, store, sender, Config{
		OTPSecret: "test-secret",
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	challenge, err := service.StartEmailOTP(context.Background(), "USER@example.com")
	if err != nil {
		t.Fatalf("StartEmailOTP: %v", err)
	}
	if challenge.Email != "user@example.com" {
		t.Fatalf("normalized email = %q", challenge.Email)
	}
	if sender.code == "" {
		t.Fatal("expected otp email to be sent")
	}

	result, err := service.VerifyEmailOTP(context.Background(), challenge.ID, sender.code)
	if err != nil {
		t.Fatalf("VerifyEmailOTP: %v", err)
	}
	if result.Token == "" || result.TokenType != "Bearer" {
		t.Fatalf("unexpected session result: %+v", result)
	}
	if result.User.Email != "user@example.com" {
		t.Fatalf("user email = %q", result.User.Email)
	}
	if len(store.sessions) != 1 {
		t.Fatalf("session count = %d", len(store.sessions))
	}
}

func TestEmailOTPRejectsWrongCodeAndCountsAttempts(t *testing.T) {
	store := newMemoryAuthStore()
	sender := &captureSender{}
	service, err := NewService(store, store, store, sender, Config{OTPSecret: "test-secret"})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	challenge, err := service.StartEmailOTP(context.Background(), "user@example.com")
	if err != nil {
		t.Fatalf("StartEmailOTP: %v", err)
	}

	_, err = service.VerifyEmailOTP(context.Background(), challenge.ID, "000000")
	if !errors.Is(err, ErrInvalidOTP) {
		t.Fatalf("expected ErrInvalidOTP, got %v", err)
	}
	record, err := store.GetOTPChallenge(context.Background(), challenge.ID)
	if err != nil {
		t.Fatalf("GetOTPChallenge: %v", err)
	}
	if record.Attempts != 1 {
		t.Fatalf("attempts = %d", record.Attempts)
	}
}

func TestExternalIdentityLoginRequiresVerifiedEmail(t *testing.T) {
	store := newMemoryAuthStore()
	service, err := NewService(store, store, store, &captureSender{}, Config{OTPSecret: "test-secret"})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	_, err = service.LoginWithExternalIdentity(context.Background(), ExternalIdentity{
		Provider:      ProviderGoogle,
		Subject:       "google-sub",
		Email:         "user@example.com",
		EmailVerified: false,
	})
	if !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("expected ErrInvalidIdentity, got %v", err)
	}
}

func TestPrimaryMethodCanAuthenticateCustomMethod(t *testing.T) {
	store := newMemoryAuthStore()
	service, err := NewService(store, store, store, &captureSender{}, Config{OTPSecret: "test-secret"})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	method := PrimaryMethodFunc(func(_ context.Context, credential Credential) (Identity, []Factor, error) {
		if credential.Value != "valid" {
			return Identity{}, nil, ErrMissingCredentials
		}
		return Identity{
			Provider: "magic_link",
			Subject:  "user@example.com",
			Email:    "user@example.com",
		}, []Factor{"magic_link"}, nil
	})

	result, err := service.LoginWithMethod(context.Background(), method, Credential{Value: "valid"})
	if err != nil {
		t.Fatalf("LoginWithMethod: %v", err)
	}
	if result.User.Email != "user@example.com" {
		t.Fatalf("user email = %q", result.User.Email)
	}
}

func TestPolicyCanRequireFakeSecondFactorBeforeSession(t *testing.T) {
	store := newMemoryAuthStore()
	sender := &captureSender{}
	service, err := NewService(store, store, store, sender, Config{
		OTPSecret:    "test-secret",
		StepUpPolicy: StaticPolicy{FactorEmailOTP, "fake_second_factor"},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	challenge, err := service.StartEmailOTP(context.Background(), "user@example.com")
	if err != nil {
		t.Fatalf("StartEmailOTP: %v", err)
	}

	_, err = service.VerifyEmailOTP(context.Background(), challenge.ID, sender.code)
	var stepUp StepUpRequiredError
	if !errors.As(err, &stepUp) {
		t.Fatalf("expected StepUpRequiredError, got %v", err)
	}
	if !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("expected ErrStepUpRequired unwrap, got %v", err)
	}
	if len(stepUp.MissingFactors) != 1 || stepUp.MissingFactors[0] != "fake_second_factor" {
		t.Fatalf("missing factors = %#v", stepUp.MissingFactors)
	}
	if len(store.sessions) != 0 {
		t.Fatalf("session count before second factor = %d", len(store.sessions))
	}

	result, err := service.CompleteStepUp(context.Background(), stepUp.User, stepUp.Identity, []Factor{FactorEmailOTP, "fake_second_factor"})
	if err != nil {
		t.Fatalf("CompleteStepUp: %v", err)
	}
	if result.Token == "" {
		t.Fatal("expected session after fake second factor")
	}
}

type captureSender struct {
	email     string
	code      string
	expiresAt time.Time
}

func (s *captureSender) SendOTP(_ context.Context, email string, code string, expiresAt time.Time) error {
	s.email = email
	s.code = code
	s.expiresAt = expiresAt
	return nil
}

type memoryAuthStore struct {
	nextUserID int64
	users      map[string]User
	identity   map[string]User
	otps       map[string]OTPChallengeRecord
	sessions   map[string]SessionRecord
}

func newMemoryAuthStore() *memoryAuthStore {
	return &memoryAuthStore{
		nextUserID: 1,
		users:      map[string]User{},
		identity:   map[string]User{},
		otps:       map[string]OTPChallengeRecord{},
		sessions:   map[string]SessionRecord{},
	}
}

func (s *memoryAuthStore) FindUserByEmail(_ context.Context, email string) (User, error) {
	user, ok := s.users[email]
	if !ok {
		return User{}, ErrNotFound
	}
	return user, nil
}

func (s *memoryAuthStore) CreateUser(_ context.Context, email string) (User, error) {
	user := User{ID: s.nextUserID, Email: email, CreatedAt: time.Now().UTC()}
	s.nextUserID++
	s.users[email] = user
	return user, nil
}

func (s *memoryAuthStore) FindUserByIdentity(_ context.Context, provider string, subject string) (User, error) {
	user, ok := s.identity[provider+"|"+subject]
	if !ok {
		return User{}, ErrNotFound
	}
	return user, nil
}

func (s *memoryAuthStore) UpsertIdentity(_ context.Context, _ int64, identity Identity) error {
	user, ok := s.users[identity.Email]
	if !ok {
		return ErrNotFound
	}
	s.identity[identity.Provider+"|"+identity.Subject] = user
	return nil
}

func (s *memoryAuthStore) SaveOTPChallenge(_ context.Context, challenge OTPChallengeRecord) error {
	s.otps[challenge.ID] = challenge
	return nil
}

func (s *memoryAuthStore) GetOTPChallenge(_ context.Context, id string) (OTPChallengeRecord, error) {
	challenge, ok := s.otps[id]
	if !ok {
		return OTPChallengeRecord{}, ErrNotFound
	}
	return challenge, nil
}

func (s *memoryAuthStore) MarkOTPChallengeConsumed(_ context.Context, id string, consumedAt time.Time) error {
	challenge, ok := s.otps[id]
	if !ok {
		return ErrNotFound
	}
	challenge.ConsumedAt = &consumedAt
	s.otps[id] = challenge
	return nil
}

func (s *memoryAuthStore) IncrementOTPAttempts(_ context.Context, id string) error {
	challenge, ok := s.otps[id]
	if !ok {
		return ErrNotFound
	}
	challenge.Attempts++
	s.otps[id] = challenge
	return nil
}

func (s *memoryAuthStore) SaveSession(_ context.Context, session SessionRecord) error {
	s.sessions[session.TokenHash] = session
	return nil
}
