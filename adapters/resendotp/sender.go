package resendotp

import (
	"context"
	"fmt"
	"html"
	"strings"
	"time"

	toolkitresend "github.com/aatuh/api-toolkit/contrib/v2/adapters/resend"
	"github.com/aatuh/api-toolkit/v2/email"
)

type Sender struct {
	sender  email.Sender
	from    string
	subject string
}

func New(apiKey string, from string, opts ...toolkitresend.Option) *Sender {
	return NewWithSender(toolkitresend.New(apiKey, opts...), from)
}

func NewWithSender(sender email.Sender, from string) *Sender {
	return &Sender{
		sender:  sender,
		from:    strings.TrimSpace(from),
		subject: "Your sign-in code",
	}
}

func (s *Sender) WithSubject(subject string) *Sender {
	s.subject = strings.TrimSpace(subject)
	return s
}

func (s *Sender) SendOTP(ctx context.Context, to string, code string, expiresAt time.Time) error {
	if s == nil || s.sender == nil {
		return fmt.Errorf("resend sender is not configured")
	}
	subject := s.subject
	if subject == "" {
		subject = "Your sign-in code"
	}
	msg := email.Message{
		From:    s.from,
		To:      []string{to},
		Subject: subject,
		Text:    fmt.Sprintf("Your sign-in code is %s. It expires at %s.", code, expiresAt.Format(time.RFC3339)),
		HTML: fmt.Sprintf(
			`<p>Your sign-in code is:</p><p style="font-size:24px;font-weight:700;letter-spacing:4px">%s</p><p>This code expires at %s.</p>`,
			html.EscapeString(code),
			html.EscapeString(expiresAt.Format(time.RFC3339)),
		),
	}
	_, err := s.sender.Send(ctx, msg)
	return err
}
