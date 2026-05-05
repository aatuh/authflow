package authflow

import "errors"

var (
	ErrNotFound             = errors.New("not found")
	ErrInvalidEmail         = errors.New("invalid email")
	ErrInvalidOTP           = errors.New("invalid otp")
	ErrExpiredChallenge     = errors.New("expired challenge")
	ErrChallengeConsumed    = errors.New("challenge already consumed")
	ErrTooManyAttempts      = errors.New("too many attempts")
	ErrProviderDisabled     = errors.New("provider disabled")
	ErrInvalidIdentity      = errors.New("invalid identity")
	ErrConfiguration        = errors.New("configuration error")
	ErrMissingCredentials   = errors.New("missing credentials")
	ErrStepUpRequired       = errors.New("step-up required")
	ErrAccountLinkingDenied = errors.New("account linking denied")
	ErrInvalidContinuation  = errors.New("invalid step-up continuation")
	ErrExpiredContinuation  = errors.New("expired step-up continuation")
)
