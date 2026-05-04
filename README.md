# authflow

Reusable Go authentication orchestration for projects that want first-party
login without tying the core package to a database, mail vendor, OAuth SDK, or
web framework.

`authflow` currently provides:

- Email OTP start and verify flow.
- Verified external identity login for providers such as Google.
- Opaque session issuing with caller-owned persistence.
- Store interfaces for users, identities, OTP challenges, and sessions.
- Extension points for custom primary methods and MFA or step-up policies.
- Optional adapters for Google ID-token verification and Resend OTP delivery.

The module is Apache-2.0 licensed.

## Install

```sh
go get github.com/aatuh/authflow
```

Optional adapters are imported only by the packages that need them:

```sh
go get github.com/aatuh/authflow/adapters/googleidtoken
go get github.com/aatuh/authflow/adapters/resendotp
```

## Core Wiring

Your application owns persistence and transport. Implement these interfaces in
your project:

- `authflow.UserStore`
- `authflow.OTPChallengeStore`
- `authflow.SessionStore`
- `authflow.OTPSender`

Then create a service:

```go
service, err := authflow.NewService(users, otps, sessions, sender, authflow.Config{
    OTPSecret:  os.Getenv("AUTH_OTP_SECRET"),
    SessionTTL: 30 * 24 * time.Hour,
})
```

The returned access token is opaque. Store only
`authflow.HashSessionToken(token)` in your database and put the raw token in
your application session mechanism, for example an HTTP-only cookie owned by a
server-rendered frontend.

## Email OTP

```go
challenge, err := service.StartEmailOTP(ctx, "user@example.com")
if err != nil {
    return err
}

result, err := service.VerifyEmailOTP(ctx, challenge.ID, submittedCode)
if err != nil {
    return err
}
```

`StartEmailOTP` stores a hashed OTP challenge and calls your `OTPSender`.
`VerifyEmailOTP` validates expiry, consumption, and attempt limits before
creating or linking the user identity and issuing a session.

See `examples/email-otp` for a Resend-backed wiring sketch.

## Google Login

The core package does not import Google SDKs. Use the adapter or implement
`authflow.ExternalIdentityVerifier` yourself:

```go
verifier := googleidtoken.New(os.Getenv("GOOGLE_CLIENT_ID"))
result, err := service.LoginWithExternalCredential(ctx, verifier, idToken)
```

The frontend should obtain the ID token with Google Identity Services. The
backend verifies the ID token and then calls the core login flow with the
verified identity.

See `examples/google-login` for a minimal wiring sketch.

## Custom Primary Methods

Use `authflow.PrimaryMethod` for login methods that are not built into the
service:

```go
method := authflow.PrimaryMethodFunc(func(ctx context.Context, credential authflow.Credential) (authflow.Identity, []authflow.Factor, error) {
    identity, err := verifyMagicLink(ctx, credential.Value)
    if err != nil {
        return authflow.Identity{}, nil, err
    }
    return identity, []authflow.Factor{"magic_link"}, nil
})

result, err := service.LoginWithMethod(ctx, method, authflow.Credential{Value: token})
```

The method returns the verified identity plus completed factors. The service
still handles user linking, step-up policy evaluation, and session issuance.

## MFA And Step-Up

Configure `authflow.StepUpPolicy` to require extra factors before a session is
issued:

```go
service, err := authflow.NewService(users, otps, sessions, sender, authflow.Config{
    OTPSecret:    os.Getenv("AUTH_OTP_SECRET"),
    StepUpPolicy: authflow.StaticPolicy{authflow.FactorEmailOTP, "totp"},
})
```

If a login is valid but lacks required factors, the service returns
`authflow.StepUpRequiredError`. Your application can create the extra challenge
with its own factor implementation and finish with:

```go
result, err := service.CompleteStepUp(ctx, stepUp.User, stepUp.Identity, []authflow.Factor{
    authflow.FactorEmailOTP,
    "totp",
})
```

The contract tests include a fake second factor to prove policy-required MFA can
block session issuance until the additional factor is completed.

## Testing

```sh
make finalize
```

CI runs `gofmt`, `go vet`, and `go test ./...`.

