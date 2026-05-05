package authflow

import (
	"context"
	"time"
)

type AuthAuditEventType string

const (
	AuthEventOTPStarted      AuthAuditEventType = "otp_started"
	AuthEventOTPFailed       AuthAuditEventType = "otp_failed"
	AuthEventOTPVerified     AuthAuditEventType = "otp_verified"
	AuthEventIdentityLinked  AuthAuditEventType = "identity_linked"
	AuthEventSessionIssued   AuthAuditEventType = "session_issued"
	AuthEventStepUpRequired  AuthAuditEventType = "step_up_required"
	AuthEventStepUpCompleted AuthAuditEventType = "step_up_completed"
)

type AuthAuditEvent struct {
	Type     AuthAuditEventType
	Time     time.Time
	Email    string
	UserID   int64
	Provider string
	Reason   string
}

type AuthEventHook interface {
	HandleAuthEvent(ctx context.Context, event AuthAuditEvent)
}

type AuthEventHookFunc func(ctx context.Context, event AuthAuditEvent)

func (f AuthEventHookFunc) HandleAuthEvent(ctx context.Context, event AuthAuditEvent) {
	f(ctx, event)
}
