package authflow

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

var errAttemptPersistence = errors.New("attempt persistence failed")
var errSessionPersistence = errors.New("session persistence failed")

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
	if len(store.snapshotSessions()) != 1 {
		t.Fatalf("session count = %d", len(store.snapshotSessions()))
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
	record := store.snapshotOTP(challenge.ID)
	if record.Attempts != 1 {
		t.Fatalf("attempts = %d", record.Attempts)
	}
}

func TestEmailOTPAttemptPersistenceFailureDoesNotFailOpen(t *testing.T) {
	store := newMemoryAuthStore()
	store.failAttemptPersistence = true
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
	if !errors.Is(err, errAttemptPersistence) {
		t.Fatalf("expected attempt persistence error, got %v", err)
	}
	if len(store.snapshotSessions()) != 0 {
		t.Fatalf("session count = %d", len(store.snapshotSessions()))
	}
}

func TestStartEmailOTPReturnsSenderFailure(t *testing.T) {
	store := newMemoryAuthStore()
	sender := &captureSender{err: errors.New("sender failed")}
	service, err := NewService(store, store, store, sender, Config{OTPSecret: "test-secret"})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	_, err = service.StartEmailOTP(context.Background(), "user@example.com")
	if err == nil {
		t.Fatal("expected sender error")
	}
}

func TestVerifyEmailOTPReturnsSessionStoreFailure(t *testing.T) {
	store := newMemoryAuthStore()
	store.failSessionPersistence = true
	sender := &captureSender{}
	service, err := NewService(store, store, store, sender, Config{OTPSecret: "test-secret"})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	challenge, err := service.StartEmailOTP(context.Background(), "user@example.com")
	if err != nil {
		t.Fatalf("StartEmailOTP: %v", err)
	}

	_, err = service.VerifyEmailOTP(context.Background(), challenge.ID, sender.code)
	if !errors.Is(err, errSessionPersistence) {
		t.Fatalf("expected session persistence error, got %v", err)
	}
}

func TestEmailOTPConcurrentValidReplayIssuesSingleSession(t *testing.T) {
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

	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := service.VerifyEmailOTP(context.Background(), challenge.ID, sender.code)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)

	successes := 0
	consumed := 0
	for err := range errs {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrChallengeConsumed):
			consumed++
		default:
			t.Fatalf("unexpected concurrent verification error: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("successes = %d", successes)
	}
	if consumed != 19 {
		t.Fatalf("consumed errors = %d", consumed)
	}
	if len(store.snapshotSessions()) != 1 {
		t.Fatalf("session count = %d", len(store.snapshotSessions()))
	}
}

func TestEmailOTPRejectsExpiredConsumedAndTooManyAttempts(t *testing.T) {
	now := time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		mutate  func(*OTPChallengeRecord)
		wantErr error
	}{
		{
			name: "expired",
			mutate: func(record *OTPChallengeRecord) {
				record.ExpiresAt = now.Add(-time.Minute)
			},
			wantErr: ErrExpiredChallenge,
		},
		{
			name: "consumed",
			mutate: func(record *OTPChallengeRecord) {
				consumedAt := now.Add(-time.Minute)
				record.ConsumedAt = &consumedAt
			},
			wantErr: ErrChallengeConsumed,
		},
		{
			name: "too many attempts",
			mutate: func(record *OTPChallengeRecord) {
				record.Attempts = 5
			},
			wantErr: ErrTooManyAttempts,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newMemoryAuthStore()
			sender := &captureSender{}
			service, err := NewService(store, store, store, sender, Config{
				OTPSecret: "test-secret",
				Now:       func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			challenge, err := service.StartEmailOTP(context.Background(), "user@example.com")
			if err != nil {
				t.Fatalf("StartEmailOTP: %v", err)
			}
			store.mutateOTP(challenge.ID, tt.mutate)

			_, err = service.VerifyEmailOTP(context.Background(), challenge.ID, sender.code)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("expected %v, got %v", tt.wantErr, err)
			}
		})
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

func TestExternalIdentityLinkingPolicy(t *testing.T) {
	tests := []struct {
		name    string
		policy  AccountLinkingPolicy
		wantErr error
	}{
		{
			name:    "default denies google email linking",
			policy:  nil,
			wantErr: ErrAccountLinkingDenied,
		},
		{
			name:   "trusted provider links by email",
			policy: TrustedProviderLinkingPolicy{ProviderGoogle: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newMemoryAuthStore()
			store.mustCreateUser("user@example.com")
			service, err := NewService(store, store, store, &captureSender{}, Config{
				OTPSecret:            "test-secret",
				AccountLinkingPolicy: tt.policy,
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}

			result, err := service.LoginWithExternalIdentity(context.Background(), ExternalIdentity{
				Provider:      ProviderGoogle,
				Subject:       "google-sub",
				Email:         "user@example.com",
				EmailVerified: true,
			})
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("expected %v, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoginWithExternalIdentity: %v", err)
			}
			if result.User.Email != "user@example.com" {
				t.Fatalf("user email = %q", result.User.Email)
			}
		})
	}
}

func TestExistingProviderSubjectLoginBypassesLinkingPolicy(t *testing.T) {
	store := newMemoryAuthStore()
	user := store.mustCreateUser("user@example.com")
	if err := store.UpsertIdentity(context.Background(), user.ID, Identity{Provider: ProviderGoogle, Subject: "google-sub", Email: "user@example.com"}); err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	service, err := NewService(store, store, store, &captureSender{}, Config{OTPSecret: "test-secret"})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	result, err := service.LoginWithExternalIdentity(context.Background(), ExternalIdentity{
		Provider:      ProviderGoogle,
		Subject:       "google-sub",
		Email:         "user@example.com",
		EmailVerified: true,
	})
	if err != nil {
		t.Fatalf("LoginWithExternalIdentity: %v", err)
	}
	if result.User.ID != user.ID {
		t.Fatalf("user ID = %d", result.User.ID)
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

func TestPrimaryMethodRejectsMissingCredentials(t *testing.T) {
	store := newMemoryAuthStore()
	service, err := NewService(store, store, store, &captureSender{}, Config{OTPSecret: "test-secret"})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	method := PrimaryMethodFunc(func(context.Context, Credential) (Identity, []Factor, error) {
		return Identity{}, nil, ErrMissingCredentials
	})

	_, err = service.LoginWithMethod(context.Background(), method, Credential{})
	if !errors.Is(err, ErrMissingCredentials) {
		t.Fatalf("expected ErrMissingCredentials, got %v", err)
	}
}

func TestStepUpContinuationFlow(t *testing.T) {
	store := newMemoryAuthStore()
	sender := &captureSender{}
	service, err := NewService(store, store, store, sender, Config{
		OTPSecret:           "test-secret",
		StepUpPolicy:        StaticPolicy{FactorEmailOTP, "fake_second_factor"},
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
	var stepUp StepUpRequiredError
	if !errors.As(err, &stepUp) {
		t.Fatalf("expected StepUpRequiredError, got %v", err)
	}
	if stepUp.ContinuationToken == "" {
		t.Fatal("expected continuation token")
	}
	if len(store.snapshotSessions()) != 0 {
		t.Fatalf("session count before second factor = %d", len(store.snapshotSessions()))
	}

	result, err := service.CompleteStepUp(context.Background(), stepUp.ContinuationToken, []Factor{"fake_second_factor"})
	if err != nil {
		t.Fatalf("CompleteStepUp: %v", err)
	}
	if result.Token == "" {
		t.Fatal("expected session after fake second factor")
	}
}

func TestStepUpContinuationRejectsExpiredReusedAndTamperedTokens(t *testing.T) {
	now := time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		advance func(*time.Time)
		token   func(string) string
		wantErr error
		reuse   bool
	}{
		{
			name: "expired",
			advance: func(now *time.Time) {
				*now = now.Add(11 * time.Minute)
			},
			token:   func(token string) string { return token },
			wantErr: ErrExpiredContinuation,
		},
		{
			name:    "tampered",
			token:   func(token string) string { return token + "tampered" },
			wantErr: ErrInvalidContinuation,
		},
		{
			name:    "reused",
			token:   func(token string) string { return token },
			wantErr: ErrChallengeConsumed,
			reuse:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newMemoryAuthStore()
			sender := &captureSender{}
			service, err := NewService(store, store, store, sender, Config{
				OTPSecret:           "test-secret",
				Now:                 func() time.Time { return now },
				StepUpPolicy:        StaticPolicy{FactorEmailOTP, "fake_second_factor"},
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
			var stepUp StepUpRequiredError
			if !errors.As(err, &stepUp) {
				t.Fatalf("expected StepUpRequiredError, got %v", err)
			}
			if tt.advance != nil {
				tt.advance(&now)
			}
			token := tt.token(stepUp.ContinuationToken)
			if tt.reuse {
				if _, err := service.CompleteStepUp(context.Background(), token, []Factor{"fake_second_factor"}); err != nil {
					t.Fatalf("first CompleteStepUp: %v", err)
				}
			}
			_, err = service.CompleteStepUp(context.Background(), token, []Factor{"fake_second_factor"})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("expected %v, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestAuthEventHookObservesSuccessAndFailure(t *testing.T) {
	store := newMemoryAuthStore()
	sender := &captureSender{}
	var events []AuthAuditEvent
	service, err := NewService(store, store, store, sender, Config{
		OTPSecret: "test-secret",
		EventHook: AuthEventHookFunc(func(_ context.Context, event AuthAuditEvent) {
			events = append(events, event)
		}),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	challenge, err := service.StartEmailOTP(context.Background(), "user@example.com")
	if err != nil {
		t.Fatalf("StartEmailOTP: %v", err)
	}
	_, _ = service.VerifyEmailOTP(context.Background(), challenge.ID, "000000")
	if _, err := service.VerifyEmailOTP(context.Background(), challenge.ID, sender.code); err != nil {
		t.Fatalf("VerifyEmailOTP: %v", err)
	}

	want := []AuthAuditEventType{
		AuthEventOTPStarted,
		AuthEventOTPFailed,
		AuthEventOTPVerified,
		AuthEventIdentityLinked,
		AuthEventSessionIssued,
	}
	if len(events) != len(want) {
		t.Fatalf("events = %#v", events)
	}
	for i, typ := range want {
		if events[i].Type != typ {
			t.Fatalf("event[%d] = %s, want %s", i, events[i].Type, typ)
		}
	}
	for _, event := range events {
		if event.Reason == sender.code {
			t.Fatalf("event leaked otp code: %#v", event)
		}
	}
}

type captureSender struct {
	email     string
	code      string
	expiresAt time.Time
	err       error
}

func (s *captureSender) SendOTP(_ context.Context, email string, code string, expiresAt time.Time) error {
	if s.err != nil {
		return s.err
	}
	s.email = email
	s.code = code
	s.expiresAt = expiresAt
	return nil
}

type memoryAuthStore struct {
	mu                     sync.Mutex
	nextUserID             int64
	users                  map[string]User
	identity               map[string]User
	otps                   map[string]OTPChallengeRecord
	sessions               map[string]SessionRecord
	stepUps                map[string]StepUpContinuationRecord
	failAttemptPersistence bool
	failSessionPersistence bool
}

func newMemoryAuthStore() *memoryAuthStore {
	return &memoryAuthStore{
		nextUserID: 1,
		users:      map[string]User{},
		identity:   map[string]User{},
		otps:       map[string]OTPChallengeRecord{},
		sessions:   map[string]SessionRecord{},
		stepUps:    map[string]StepUpContinuationRecord{},
	}
}

func (s *memoryAuthStore) FindUserByEmail(_ context.Context, email string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.users[email]
	if !ok {
		return User{}, ErrNotFound
	}
	return user, nil
}

func (s *memoryAuthStore) CreateUser(_ context.Context, email string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createUserLocked(email), nil
}

func (s *memoryAuthStore) mustCreateUser(email string) User {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createUserLocked(email)
}

func (s *memoryAuthStore) createUserLocked(email string) User {
	user := User{ID: s.nextUserID, Email: email, CreatedAt: time.Now().UTC()}
	s.nextUserID++
	s.users[email] = user
	return user
}

func (s *memoryAuthStore) FindUserByIdentity(_ context.Context, provider string, subject string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.identity[provider+"|"+subject]
	if !ok {
		return User{}, ErrNotFound
	}
	return user, nil
}

func (s *memoryAuthStore) UpsertIdentity(_ context.Context, userID int64, identity Identity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, user := range s.users {
		if user.ID == userID {
			s.identity[identity.Provider+"|"+identity.Subject] = user
			return nil
		}
	}
	return ErrNotFound
}

func (s *memoryAuthStore) SaveOTPChallenge(_ context.Context, challenge OTPChallengeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.otps[challenge.ID] = challenge
	return nil
}

func (s *memoryAuthStore) VerifyOTPChallenge(_ context.Context, id string, codeHash string, now time.Time, maxAttempts int) (OTPChallengeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	challenge, ok := s.otps[id]
	if !ok {
		return OTPChallengeRecord{}, ErrNotFound
	}
	if challenge.ConsumedAt != nil {
		return OTPChallengeRecord{}, ErrChallengeConsumed
	}
	if !challenge.ExpiresAt.After(now) {
		return OTPChallengeRecord{}, ErrExpiredChallenge
	}
	if challenge.Attempts >= maxAttempts {
		return OTPChallengeRecord{}, ErrTooManyAttempts
	}
	if challenge.CodeHash != codeHash {
		if s.failAttemptPersistence {
			return OTPChallengeRecord{}, errAttemptPersistence
		}
		challenge.Attempts++
		s.otps[id] = challenge
		return OTPChallengeRecord{}, ErrInvalidOTP
	}
	consumedAt := now
	challenge.ConsumedAt = &consumedAt
	s.otps[id] = challenge
	return challenge, nil
}

func (s *memoryAuthStore) SaveStepUpContinuation(_ context.Context, continuation StepUpContinuationRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stepUps[continuation.TokenHash] = continuation
	return nil
}

func (s *memoryAuthStore) ConsumeStepUpContinuation(_ context.Context, tokenHash string, now time.Time) (StepUpContinuationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	continuation, ok := s.stepUps[tokenHash]
	if !ok {
		return StepUpContinuationRecord{}, ErrNotFound
	}
	if continuation.ConsumedAt != nil {
		return StepUpContinuationRecord{}, ErrChallengeConsumed
	}
	if !continuation.ExpiresAt.After(now) {
		return StepUpContinuationRecord{}, ErrExpiredContinuation
	}
	consumedAt := now
	continuation.ConsumedAt = &consumedAt
	s.stepUps[tokenHash] = continuation
	return continuation, nil
}

func (s *memoryAuthStore) SaveSession(_ context.Context, session SessionRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failSessionPersistence {
		return errSessionPersistence
	}
	s.sessions[session.TokenHash] = session
	return nil
}

func (s *memoryAuthStore) snapshotOTP(id string) OTPChallengeRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.otps[id]
}

func (s *memoryAuthStore) mutateOTP(id string, mutate func(*OTPChallengeRecord)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.otps[id]
	mutate(&record)
	s.otps[id] = record
}

func (s *memoryAuthStore) snapshotSessions() map[string]SessionRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	sessions := make(map[string]SessionRecord, len(s.sessions))
	for key, session := range s.sessions {
		sessions[key] = session
	}
	return sessions
}
