## Executive summary
Reviewed `/home/aatu/projects/saas/authflow` at `main`, tag `v0.1.0`. Scope included the core Go package, adapters, examples, tests, Makefile, CI workflow, dependency management, and README documentation. There was no active production-code diff during this audit.

The module has a good first-cut reusable shape. The core `authflow` package does not import HTTP, database, Resend, Google SDK, or TilaFix packages; vendor integrations are isolated under `adapters/googleidtoken` and `adapters/resendotp`. The public API is small enough to understand quickly, and the README explains the intended ownership boundary: applications own persistence and transport.

The main risks are auth correctness and security, not basic structure. OTP verification relies on separate read and consume store calls, account linking by email is unconditional, and step-up completion can issue a session from caller-provided `User`, `Identity`, and factors without a persisted or signed continuation.

The existing quality gate passed. `make finalize` ran `test -z "$(gofmt -l .)"`, `GOWORK=off go vet ./...`, and `GOWORK=off go test ./...`; core tests passed and both adapter packages reported `[no test files]`.

The package is promising for v0.1, but it is not yet hardened enough to treat as reusable authentication infrastructure across projects without tightening the persistence contracts, linking policy, step-up lifecycle, and tests.

## Scorecard
| Dimension                              | Score | Notes |
|----------------------------------------|------:|-------|
| Architecture & boundaries              |  7/10 | Clean core/adapters dependency direction; reusable `User` still contains TilaFix-specific profile fields. |
| SOLID / cohesion / coupling            |  7/10 | Service and ports are cohesive, but security-critical interfaces encode weak temporal contracts. |
| Correctness & robustness               |  6/10 | Happy paths are clear; concurrency, sender failure, store failure, and lifecycle edge cases are weak. |
| Security                               |  5/10 | Good random token and HMAC OTP primitives; OTP replay, implicit email linking, and step-up continuation risks are material. |
| Test effectiveness                     |  5/10 | Core happy paths and one MFA contract are covered; adapters, negative paths, failure paths, and concurrency are not. |
| Change safety & backward compatibility |  7/10 | Small API and CI help; fixing store contracts and `User` shape will likely be breaking after `v0.1.0`. |
| Operability & observability            |  6/10 | Reasonable for a library; no event hooks, audit hooks, or structured auth failure visibility points. |
| Clarity & developer experience         |  8/10 | README, examples, names, and package entrypoints are easy to follow. |
| Extensibility                          |  7/10 | Custom primary methods and policies exist; session lifecycle, linking policy, and step-up state need stronger extension points. |
| Overall                                |  6/10 | Good reusable foundation with several high-value hardening gaps before broad reuse. |

Confidence: high

## Findings by severity
### Critical
- None found.

### High
- OTP verification is not atomic. `VerifyEmailOTP` reads a challenge at `service.go:112`, checks state in memory at `service.go:117` through `service.go:124`, creates or links a user at `service.go:135`, and only marks the challenge consumed at `service.go:139`. The `OTPChallengeStore` contract splits these operations into `GetOTPChallenge`, `MarkOTPChallengeConsumed`, and `IncrementOTPAttempts` at `types.go:77` through `types.go:82`. Inferred risk: two concurrent valid submissions can both pass the checks and issue sessions unless every persistence adapter adds its own locking or compare-and-set semantics.
- Account linking by email is unconditional. `ensureUserForIdentity` first looks up a provider/subject identity at `service.go:205`, then falls back to `FindUserByEmail` at `service.go:212`, and links the new identity with `UpsertIdentity` at `service.go:219`. Inferred risk: a future external provider or custom primary method with weak email assurance could attach to an existing account solely by claiming the same email.
- Step-up completion is not bound to a server-side challenge. `CompleteStepUp` accepts a caller-provided `User`, `Identity`, and completed factors at `service.go:189` through `service.go:197`; `finishAuth` then issues a session at `service.go:244` if policy requirements are satisfied. Inferred risk: applications must build their own continuation integrity and expiry correctly, or a caller can complete MFA with replayed or tampered state.

### Medium
- Failed OTP attempt increments are ignored. `VerifyEmailOTP` calls `_ = s.otps.IncrementOTPAttempts(ctx, challengeID)` at `service.go:127`. If the store write fails, brute-force protection can fail open while the caller only sees `ErrInvalidOTP`.
- Reusable `User` contains product-specific fields. `DefaultOwnerName` and `DefaultContactInfo` appear in the public core type at `types.go:16` and `types.go:17`. Observed fact: these fields are TilaFix venue-owner profile concepts, not generic authentication identity data.
- Session lifecycle support is incomplete. `SessionStore` only exposes `SaveSession` at `types.go:84` through `types.go:86`, while README claims opaque session issuing at `README.md:11`. Validation, revocation, rotation, logout, and cleanup are left entirely to each application, so downstream projects are likely to reimplement inconsistent session semantics.
- Optional adapters make core dependency management heavier than the boundary suggests. The README says adapters are optional at `README.md:24`, but root `go.mod` directly requires `google.golang.org/api`, `github.com/aatuh/api-toolkit/v2`, and `github.com/aatuh/api-toolkit/contrib/v2` at `go.mod:5` through `go.mod:9`. Inferred risk: consumers importing only the core module still inherit a broader dependency and supply-chain surface.

### Low
- `StartEmailOTP` stores a valid challenge before sending email. `SaveOTPChallenge` happens at `service.go:97`, then `SendOTP` at `service.go:100`. If sending fails, a valid but undelivered challenge remains unless the application store has cleanup behavior.
- Adapter packages have no tests. `make finalize` output reported `? github.com/aatuh/authflow/adapters/googleidtoken [no test files]` and `? github.com/aatuh/authflow/adapters/resendotp [no test files]`.
- Examples are useful sketches but intentionally non-runnable. Both examples use `//go:build ignore` and placeholder `panic` stores, for example `examples/email-otp/main.go:33` through `examples/email-otp/main.go:35` and `examples/google-login/main.go:36` through `examples/google-login/main.go:38`. This is acceptable for sketches, but it does not prove integration wiring or store contracts.

## Hexagonal architecture verdict
The package is partially hexagonal and mostly clean. The core package owns auth orchestration and depends on interfaces: `UserStore`, `OTPChallengeStore`, `SessionStore`, `OTPSender`, `ExternalIdentityVerifier`, `PrimaryMethod`, and `StepUpPolicy`.

Adapters depend inward on `authflow`, not the reverse. Google SDK usage is isolated in `adapters/googleidtoken/verifier.go`, and Resend/api-toolkit usage is isolated in `adapters/resendotp/sender.go`.

The main boundary leak is the public `User` type carrying TilaFix-specific owner profile fields. The more important design leak is semantic rather than import-based: atomic OTP consumption, linking trust, and step-up continuation integrity are pushed to downstream adapters/applications without first-class core contracts.

The architecture is not framework-centric; it is a clean reusable service layer with incomplete security-sensitive ports.

## Test verdict
Covered well: email OTP happy path creates user, identity, and session (`service_test.go:10`); wrong OTP increments attempts (`service_test.go:48`); external identity requires verified email (`service_test.go:73`); custom primary method login works (`service_test.go:91`); and a fake second factor can block session issuance until completion (`service_test.go:117`).

Weak areas: expired OTP, consumed OTP, max-attempt lockout, failed attempt increment errors, sender failure cleanup, concurrent OTP replay, account-linking policy, step-up continuation tampering/replay, session lifecycle behavior, Google adapter behavior, and Resend adapter behavior.

The tests are useful but not yet confidence-building for reusable auth infrastructure. They validate core happy paths and one policy contract, but they do not exercise the highest-risk security edges.

## Best next fixes
1. Replace the split OTP read/consume/attempt update contract with atomic verification and consumption semantics.
2. Add an explicit account-linking policy and default it conservatively.
3. Redesign step-up around a persisted or signed continuation token with expiry, user, identity, and completed-factor binding.
4. Treat failed attempt increments as real errors or move failed-attempt handling into the same atomic OTP verification operation.
5. Remove TilaFix-specific profile fields from `authflow.User` and document where applications should keep profile data.
6. Split optional Google and Resend adapters into separate modules or otherwise reduce core dependency impact.
7. Add negative-path, concurrency, adapter, and session lifecycle tests.

## Optional follow-up
Use `/home/aatu/projects/saas/authflow/.audits/codebase_audit_v1/remediation_backlog.md` as the implementation plan for a hardening pass, then run a second audit iteration and recalculate the mean score against the 8.0 target.
