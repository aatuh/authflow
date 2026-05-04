//go:build ignore

package main

import (
	"context"
	"fmt"
	"os"

	"github.com/aatuh/authflow"
	"github.com/aatuh/authflow/adapters/resendotp"
)

func main() {
	ctx := context.Background()
	stores := newPostgresStores(os.Getenv("DATABASE_URL"))
	sender := resendotp.New(os.Getenv("RESEND_API_KEY"), "Auth <auth@example.com>")

	service, err := authflow.NewService(stores, stores, stores, sender, authflow.Config{
		OTPSecret: os.Getenv("AUTH_OTP_SECRET"),
	})
	if err != nil {
		panic(err)
	}

	challenge, err := service.StartEmailOTP(ctx, "user@example.com")
	if err != nil {
		panic(err)
	}
	fmt.Println("sent challenge", challenge.ID)
}

func newPostgresStores(string) *postgresStores {
	panic("replace with stores that implement authflow.UserStore, authflow.OTPChallengeStore, and authflow.SessionStore")
}

type postgresStores struct{}
