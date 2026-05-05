//go:build ignore

package main

import (
	"context"
	"os"
	"time"

	"github.com/aatuh/authflow"
	"github.com/aatuh/authflow/adapters/googleidtoken"
)

func main() {
	ctx := context.Background()
	stores := newPostgresStores(os.Getenv("DATABASE_URL"))

	service, err := authflow.NewService(stores, stores, stores, authflow.OTPSenderFunc(disabledOTP), authflow.Config{
		OTPSecret: os.Getenv("AUTH_OTP_SECRET"),
		AccountLinkingPolicy: authflow.TrustedProviderLinkingPolicy{
			authflow.ProviderEmailOTP: true,
			authflow.ProviderGoogle:   true,
		},
	})
	if err != nil {
		panic(err)
	}

	verifier := googleidtoken.New(os.Getenv("GOOGLE_CLIENT_ID"))
	_, err = service.LoginWithExternalCredential(ctx, verifier, "google-id-token-from-frontend")
	if err != nil {
		panic(err)
	}
}

func disabledOTP(context.Context, string, string, time.Time) error {
	panic("email otp is disabled in this example")
}

func newPostgresStores(string) *postgresStores {
	panic("replace with stores that implement authflow.UserStore, authflow.OTPChallengeStore, and authflow.SessionStore")
}

type postgresStores struct{}
