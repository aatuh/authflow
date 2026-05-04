package authflow

import "errors"

var (
	ErrNotFound           = errors.New("not found")
	ErrInvalidEmail       = errors.New("invalid email")
	ErrInvalidOTP         = errors.New("invalid otp")
	ErrExpiredChallenge   = errors.New("expired challenge")
	ErrChallengeConsumed  = errors.New("challenge already consumed")
	ErrTooManyAttempts    = errors.New("too many attempts")
	ErrProviderDisabled   = errors.New("provider disabled")
	ErrInvalidIdentity    = errors.New("invalid identity")
	ErrConfiguration      = errors.New("configuration error")
	ErrMissingCredentials = errors.New("missing credentials")
	ErrStepUpRequired     = errors.New("step-up required")
)
