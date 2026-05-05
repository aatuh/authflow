package authflow

import (
	"context"
	"time"
)

const (
	ProviderEmailOTP = "email_otp"
	ProviderGoogle   = "google"
)

type User struct {
	ID        int64      `json:"id"`
	Email     string     `json:"email"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

type Identity struct {
	Provider string
	Subject  string
	Email    string
}

type ExternalIdentity struct {
	Provider      string
	Subject       string
	Email         string
	EmailVerified bool
}

type OTPChallenge struct {
	ID        string    `json:"challenge_id"`
	Email     string    `json:"email"`
	ExpiresAt time.Time `json:"expires_at"`
}

type OTPChallengeRecord struct {
	ID         string
	Email      string
	CodeHash   string
	ExpiresAt  time.Time
	ConsumedAt *time.Time
	Attempts   int
}

type StepUpContinuationRecord struct {
	TokenHash        string
	User             User
	Identity         Identity
	RequiredFactors  []Factor
	CompletedFactors []Factor
	ExpiresAt        time.Time
	CreatedAt        time.Time
	ConsumedAt       *time.Time
}

type SessionRecord struct {
	ID        string
	UserID    int64
	TokenHash string
	ExpiresAt time.Time
	CreatedAt time.Time
}

type AuthResult struct {
	Token     string    `json:"access_token"`
	TokenType string    `json:"token_type"`
	ExpiresAt time.Time `json:"expires_at"`
	User      User      `json:"user"`
}

type Credential struct {
	Value    string
	Metadata map[string]string
}

type UserStore interface {
	FindUserByEmail(ctx context.Context, email string) (User, error)
	CreateUser(ctx context.Context, email string) (User, error)
	FindUserByIdentity(ctx context.Context, provider string, subject string) (User, error)
	UpsertIdentity(ctx context.Context, userID int64, identity Identity) error
}

type OTPChallengeStore interface {
	SaveOTPChallenge(ctx context.Context, challenge OTPChallengeRecord) error
	VerifyOTPChallenge(ctx context.Context, id string, codeHash string, now time.Time, maxAttempts int) (OTPChallengeRecord, error)
}

type StepUpContinuationStore interface {
	SaveStepUpContinuation(ctx context.Context, continuation StepUpContinuationRecord) error
	ConsumeStepUpContinuation(ctx context.Context, tokenHash string, now time.Time) (StepUpContinuationRecord, error)
}

type SessionStore interface {
	SaveSession(ctx context.Context, session SessionRecord) error
}

type OTPSender interface {
	SendOTP(ctx context.Context, email string, code string, expiresAt time.Time) error
}

type OTPSenderFunc func(ctx context.Context, email string, code string, expiresAt time.Time) error

func (f OTPSenderFunc) SendOTP(ctx context.Context, email string, code string, expiresAt time.Time) error {
	return f(ctx, email, code, expiresAt)
}

type ExternalIdentityVerifier interface {
	Verify(ctx context.Context, credential string) (ExternalIdentity, error)
}

type PrimaryMethod interface {
	Authenticate(ctx context.Context, credential Credential) (Identity, []Factor, error)
}

type PrimaryMethodFunc func(ctx context.Context, credential Credential) (Identity, []Factor, error)

func (f PrimaryMethodFunc) Authenticate(ctx context.Context, credential Credential) (Identity, []Factor, error) {
	return f(ctx, credential)
}
