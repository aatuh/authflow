package authflow

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type Factor string

const (
	FactorEmailOTP Factor = Factor(ProviderEmailOTP)
	FactorGoogle   Factor = Factor(ProviderGoogle)
)

type AuthEvent struct {
	User             User
	Identity         Identity
	CompletedFactors []Factor
	Time             time.Time
}

type StepUpPolicy interface {
	RequiredFactors(ctx context.Context, event AuthEvent) ([]Factor, error)
}

type NoStepUpPolicy struct{}

func (NoStepUpPolicy) RequiredFactors(context.Context, AuthEvent) ([]Factor, error) {
	return nil, nil
}

type StaticPolicy []Factor

func (p StaticPolicy) RequiredFactors(context.Context, AuthEvent) ([]Factor, error) {
	return append([]Factor(nil), p...), nil
}

type StepUpRequiredError struct {
	User             User
	Identity         Identity
	MissingFactors   []Factor
	CompletedFactors []Factor
}

func (e StepUpRequiredError) Error() string {
	if len(e.MissingFactors) == 0 {
		return ErrStepUpRequired.Error()
	}
	parts := make([]string, 0, len(e.MissingFactors))
	for _, factor := range e.MissingFactors {
		parts = append(parts, string(factor))
	}
	return fmt.Sprintf("%s: %s", ErrStepUpRequired, strings.Join(parts, ", "))
}

func (e StepUpRequiredError) Unwrap() error {
	return ErrStepUpRequired
}

func MissingFactors(required []Factor, completed []Factor) []Factor {
	if len(required) == 0 {
		return nil
	}
	completedSet := make(map[Factor]struct{}, len(completed))
	for _, factor := range completed {
		if factor == "" {
			continue
		}
		completedSet[factor] = struct{}{}
	}
	missing := make([]Factor, 0, len(required))
	seen := make(map[Factor]struct{}, len(required))
	for _, factor := range required {
		if factor == "" {
			continue
		}
		if _, ok := seen[factor]; ok {
			continue
		}
		seen[factor] = struct{}{}
		if _, ok := completedSet[factor]; !ok {
			missing = append(missing, factor)
		}
	}
	return missing
}
