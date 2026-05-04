package authflow

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"strings"
	"time"
)

type Config struct {
	OTPCodeLength  int
	OTPTTL         time.Duration
	OTPMaxAttempts int
	OTPSecret      string
	SessionTTL     time.Duration
	Now            func() time.Time
	StepUpPolicy   StepUpPolicy
}

type Service struct {
	users    UserStore
	otps     OTPChallengeStore
	sessions SessionStore
	sender   OTPSender
	cfg      Config
}

func NewService(users UserStore, otps OTPChallengeStore, sessions SessionStore, sender OTPSender, cfg Config) (*Service, error) {
	if users == nil || otps == nil || sessions == nil {
		return nil, fmt.Errorf("%w: auth stores are required", ErrConfiguration)
	}
	if sender == nil {
		return nil, fmt.Errorf("%w: otp sender is required", ErrConfiguration)
	}
	if cfg.OTPCodeLength == 0 {
		cfg.OTPCodeLength = 6
	}
	if cfg.OTPCodeLength < 6 || cfg.OTPCodeLength > 10 {
		return nil, fmt.Errorf("%w: otp code length must be between 6 and 10", ErrConfiguration)
	}
	if cfg.OTPTTL == 0 {
		cfg.OTPTTL = 10 * time.Minute
	}
	if cfg.OTPMaxAttempts == 0 {
		cfg.OTPMaxAttempts = 5
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 30 * 24 * time.Hour
	}
	if strings.TrimSpace(cfg.OTPSecret) == "" {
		return nil, fmt.Errorf("%w: otp secret is required", ErrConfiguration)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.StepUpPolicy == nil {
		cfg.StepUpPolicy = NoStepUpPolicy{}
	}
	return &Service{
		users:    users,
		otps:     otps,
		sessions: sessions,
		sender:   sender,
		cfg:      cfg,
	}, nil
}

func (s *Service) StartEmailOTP(ctx context.Context, email string) (OTPChallenge, error) {
	normalized, err := NormalizeEmail(email)
	if err != nil {
		return OTPChallenge{}, err
	}
	id, err := randomURLToken(18)
	if err != nil {
		return OTPChallenge{}, err
	}
	code, err := randomDigits(s.cfg.OTPCodeLength)
	if err != nil {
		return OTPChallenge{}, err
	}
	now := s.cfg.Now().UTC()
	expiresAt := now.Add(s.cfg.OTPTTL)
	record := OTPChallengeRecord{
		ID:        id,
		Email:     normalized,
		CodeHash:  s.hashOTP(id, code),
		ExpiresAt: expiresAt,
	}
	if err := s.otps.SaveOTPChallenge(ctx, record); err != nil {
		return OTPChallenge{}, err
	}
	if err := s.sender.SendOTP(ctx, normalized, code, expiresAt); err != nil {
		return OTPChallenge{}, err
	}
	return OTPChallenge{ID: id, Email: normalized, ExpiresAt: expiresAt}, nil
}

func (s *Service) VerifyEmailOTP(ctx context.Context, challengeID string, code string) (AuthResult, error) {
	challengeID = strings.TrimSpace(challengeID)
	code = strings.TrimSpace(code)
	if challengeID == "" || code == "" {
		return AuthResult{}, ErrInvalidOTP
	}
	record, err := s.otps.GetOTPChallenge(ctx, challengeID)
	if err != nil {
		return AuthResult{}, err
	}
	now := s.cfg.Now().UTC()
	if record.ConsumedAt != nil {
		return AuthResult{}, ErrChallengeConsumed
	}
	if !record.ExpiresAt.After(now) {
		return AuthResult{}, ErrExpiredChallenge
	}
	if record.Attempts >= s.cfg.OTPMaxAttempts {
		return AuthResult{}, ErrTooManyAttempts
	}
	if !hmac.Equal([]byte(record.CodeHash), []byte(s.hashOTP(challengeID, code))) {
		_ = s.otps.IncrementOTPAttempts(ctx, challengeID)
		return AuthResult{}, ErrInvalidOTP
	}
	identity := Identity{
		Provider: ProviderEmailOTP,
		Subject:  record.Email,
		Email:    record.Email,
	}
	user, err := s.ensureUserForIdentity(ctx, identity)
	if err != nil {
		return AuthResult{}, err
	}
	if err := s.otps.MarkOTPChallengeConsumed(ctx, challengeID, now); err != nil {
		return AuthResult{}, err
	}
	return s.finishAuth(ctx, user, identity, []Factor{FactorEmailOTP})
}

func (s *Service) LoginWithExternalCredential(ctx context.Context, verifier ExternalIdentityVerifier, credential string) (AuthResult, error) {
	if verifier == nil {
		return AuthResult{}, ErrProviderDisabled
	}
	if strings.TrimSpace(credential) == "" {
		return AuthResult{}, ErrMissingCredentials
	}
	identity, err := verifier.Verify(ctx, credential)
	if err != nil {
		return AuthResult{}, err
	}
	return s.LoginWithExternalIdentity(ctx, identity)
}

func (s *Service) LoginWithExternalIdentity(ctx context.Context, identity ExternalIdentity) (AuthResult, error) {
	if !identity.EmailVerified {
		return AuthResult{}, ErrInvalidIdentity
	}
	return s.LoginWithIdentity(ctx, Identity{
		Provider: identity.Provider,
		Subject:  identity.Subject,
		Email:    identity.Email,
	}, []Factor{Factor(identity.Provider)})
}

func (s *Service) LoginWithMethod(ctx context.Context, method PrimaryMethod, credential Credential) (AuthResult, error) {
	if method == nil {
		return AuthResult{}, ErrProviderDisabled
	}
	identity, completed, err := method.Authenticate(ctx, credential)
	if err != nil {
		return AuthResult{}, err
	}
	return s.LoginWithIdentity(ctx, identity, completed)
}

func (s *Service) LoginWithIdentity(ctx context.Context, identity Identity, completedFactors []Factor) (AuthResult, error) {
	user, err := s.ensureUserForIdentity(ctx, identity)
	if err != nil {
		return AuthResult{}, err
	}
	return s.finishAuth(ctx, user, identity, completedFactors)
}

func (s *Service) CompleteStepUp(ctx context.Context, user User, identity Identity, completedFactors []Factor) (AuthResult, error) {
	if user.ID == 0 {
		return AuthResult{}, ErrInvalidIdentity
	}
	identity, err := normalizeIdentity(identity)
	if err != nil {
		return AuthResult{}, err
	}
	return s.finishAuth(ctx, user, identity, completedFactors)
}

func (s *Service) ensureUserForIdentity(ctx context.Context, identity Identity) (User, error) {
	identity, err := normalizeIdentity(identity)
	if err != nil {
		return User{}, err
	}
	user, err := s.users.FindUserByIdentity(ctx, identity.Provider, identity.Subject)
	if err == nil {
		return user, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return User{}, err
	}
	user, err = s.users.FindUserByEmail(ctx, identity.Email)
	if errors.Is(err, ErrNotFound) {
		user, err = s.users.CreateUser(ctx, identity.Email)
	}
	if err != nil {
		return User{}, err
	}
	if err := s.users.UpsertIdentity(ctx, user.ID, identity); err != nil {
		return User{}, err
	}
	return user, nil
}

func (s *Service) finishAuth(ctx context.Context, user User, identity Identity, completedFactors []Factor) (AuthResult, error) {
	completed := copyFactors(completedFactors)
	required, err := s.cfg.StepUpPolicy.RequiredFactors(ctx, AuthEvent{
		User:             user,
		Identity:         identity,
		CompletedFactors: completed,
		Time:             s.cfg.Now().UTC(),
	})
	if err != nil {
		return AuthResult{}, err
	}
	if missing := MissingFactors(required, completed); len(missing) > 0 {
		return AuthResult{}, StepUpRequiredError{
			User:             user,
			Identity:         identity,
			MissingFactors:   missing,
			CompletedFactors: completed,
		}
	}
	return s.issueSession(ctx, user)
}

func (s *Service) issueSession(ctx context.Context, user User) (AuthResult, error) {
	raw, err := randomURLToken(32)
	if err != nil {
		return AuthResult{}, err
	}
	id, err := randomURLToken(18)
	if err != nil {
		return AuthResult{}, err
	}
	now := s.cfg.Now().UTC()
	expiresAt := now.Add(s.cfg.SessionTTL)
	session := SessionRecord{
		ID:        id,
		UserID:    user.ID,
		TokenHash: HashSessionToken(raw),
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}
	if err := s.sessions.SaveSession(ctx, session); err != nil {
		return AuthResult{}, err
	}
	return AuthResult{
		Token:     raw,
		TokenType: "Bearer",
		ExpiresAt: expiresAt,
		User:      user,
	}, nil
}

func NormalizeEmail(value string) (string, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return "", ErrInvalidEmail
	}
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Address != value {
		return "", ErrInvalidEmail
	}
	return value, nil
}

func HashSessionToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func normalizeIdentity(identity Identity) (Identity, error) {
	identity.Provider = strings.TrimSpace(identity.Provider)
	identity.Subject = strings.TrimSpace(identity.Subject)
	if identity.Provider == "" || identity.Subject == "" {
		return Identity{}, ErrInvalidIdentity
	}
	email, err := NormalizeEmail(identity.Email)
	if err != nil {
		return Identity{}, err
	}
	identity.Email = email
	return identity, nil
}

func copyFactors(factors []Factor) []Factor {
	if len(factors) == 0 {
		return nil
	}
	copied := make([]Factor, 0, len(factors))
	for _, factor := range factors {
		if factor != "" {
			copied = append(copied, factor)
		}
	}
	return copied
}

func (s *Service) hashOTP(challengeID string, code string) string {
	mac := hmac.New(sha256.New, []byte(s.cfg.OTPSecret))
	_, _ = mac.Write([]byte(challengeID))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

func randomURLToken(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func randomDigits(length int) (string, error) {
	var b strings.Builder
	b.Grow(length)
	limit := big.NewInt(10)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		b.WriteByte(byte('0' + n.Int64()))
	}
	return b.String(), nil
}
