package googleidtoken

import (
	"context"
	"errors"
	"testing"

	"github.com/aatuh/authflow"
	"google.golang.org/api/idtoken"
)

func TestVerifierRequiresAudience(t *testing.T) {
	_, err := Verifier{}.Verify(context.Background(), "token")
	if !errors.Is(err, authflow.ErrConfiguration) {
		t.Fatalf("expected ErrConfiguration, got %v", err)
	}
}

func TestVerifierWrapsInvalidCredentials(t *testing.T) {
	verifier := Verifier{
		Audience: "client-id",
		validate: func(context.Context, string, string) (*idtoken.Payload, error) {
			return nil, errors.New("invalid token")
		},
	}

	_, err := verifier.Verify(context.Background(), "token")
	if !errors.Is(err, authflow.ErrInvalidIdentity) {
		t.Fatalf("expected ErrInvalidIdentity, got %v", err)
	}
}

func TestVerifierMapsGoogleClaims(t *testing.T) {
	var gotCredential string
	var gotAudience string
	verifier := Verifier{
		Audience: "client-id",
		validate: func(_ context.Context, credential string, audience string) (*idtoken.Payload, error) {
			gotCredential = credential
			gotAudience = audience
			return &idtoken.Payload{
				Subject: "google-sub",
				Claims: map[string]interface{}{
					"email":          "user@example.com",
					"email_verified": true,
				},
			}, nil
		},
	}

	identity, err := verifier.Verify(context.Background(), " token ")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if gotCredential != "token" {
		t.Fatalf("credential = %q", gotCredential)
	}
	if gotAudience != "client-id" {
		t.Fatalf("audience = %q", gotAudience)
	}
	if identity.Provider != authflow.ProviderGoogle || identity.Subject != "google-sub" || identity.Email != "user@example.com" || !identity.EmailVerified {
		t.Fatalf("identity = %#v", identity)
	}
}
