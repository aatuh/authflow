package resendotp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aatuh/api-toolkit/v2/email"
)

var errSend = errors.New("send failed")

func TestSenderBuildsDefaultMessage(t *testing.T) {
	fake := &fakeEmailSender{}
	sender := NewWithSender(fake, "Auth <auth@example.com>")
	expiresAt := time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)

	if err := sender.SendOTP(context.Background(), "user@example.com", "123456", expiresAt); err != nil {
		t.Fatalf("SendOTP: %v", err)
	}
	msg := fake.message
	if msg.From != "Auth <auth@example.com>" {
		t.Fatalf("from = %q", msg.From)
	}
	if len(msg.To) != 1 || msg.To[0] != "user@example.com" {
		t.Fatalf("to = %#v", msg.To)
	}
	if msg.Subject != "Your sign-in code" {
		t.Fatalf("subject = %q", msg.Subject)
	}
	if !strings.Contains(msg.Text, "123456") || !strings.Contains(msg.Text, expiresAt.Format(time.RFC3339)) {
		t.Fatalf("text = %q", msg.Text)
	}
}

func TestSenderEscapesHTMLAndUsesCustomSubject(t *testing.T) {
	fake := &fakeEmailSender{}
	sender := NewWithSender(fake, "Auth <auth@example.com>").WithSubject("Sign in")

	if err := sender.SendOTP(context.Background(), "user@example.com", `<123&456>`, time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("SendOTP: %v", err)
	}
	if fake.message.Subject != "Sign in" {
		t.Fatalf("subject = %q", fake.message.Subject)
	}
	if strings.Contains(fake.message.HTML, "<123&456>") {
		t.Fatalf("html was not escaped: %q", fake.message.HTML)
	}
	if !strings.Contains(fake.message.HTML, "&lt;123&amp;456&gt;") {
		t.Fatalf("escaped code missing from html: %q", fake.message.HTML)
	}
}

func TestSenderPropagatesConfigurationAndSendErrors(t *testing.T) {
	if err := (*Sender)(nil).SendOTP(context.Background(), "user@example.com", "123456", time.Now()); err == nil {
		t.Fatal("expected nil sender configuration error")
	}

	fake := &fakeEmailSender{err: errSend}
	err := NewWithSender(fake, "Auth <auth@example.com>").SendOTP(context.Background(), "user@example.com", "123456", time.Now())
	if !errors.Is(err, errSend) {
		t.Fatalf("expected send error, got %v", err)
	}
}

type fakeEmailSender struct {
	message email.Message
	err     error
}

func (s *fakeEmailSender) Send(_ context.Context, msg email.Message) (string, error) {
	s.message = msg
	return "message-id", s.err
}
