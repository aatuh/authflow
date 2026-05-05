## Executive summary
Reviewed `/home/aatu/projects/saas/authflow` at remediation commit `0c5d74f feat: harden authflow security contracts`. Scope included the full root Go module, adapter modules, examples, README, Makefile, and GitHub Actions workflow. No production code was changed during this audit.

The v1 hardening work materially improved the module. The core package remains free of HTTP, database, Google SDK, Resend, and TilaFix dependencies, while Google and Resend integrations now live in separate adapter modules. The highest-risk v1 issues around split OTP verification, implicit provider linking, caller-provided step-up completion state, product-specific user fields, and missing adapter tests have been addressed with clear contracts and tests.

The code is now around the requested target quality level. The mean of the nine scored dimensions is 8.06, and the overall score is 8.0. The remaining concerns are not release-blocking for a small reusable library, but they are worth scheduling before treating authflow as a mature authentication platform: user creation/linking still spans several store calls, the session abstraction only issues sessions, and the quality gate does not include race, coverage, or dependency/security checks.

The repository quality gate passed. I ran `make finalize`, which executed `test -z "$(gofmt -l .)"`, `GOWORK=off go vet ./...`, `GOWORK=off go test ./...`, plus vet and tests for `adapters/googleidtoken` and `adapters/resendotp`; all completed successfully.

## Scorecard
| Dimension                              | Score | Notes |
|----------------------------------------|------:|-------|
| Architecture & boundaries              | 8.5/10 | Core imports only standard library packages; adapter dependencies are isolated in separate modules under `adapters/*`. |
| SOLID / cohesion / coupling            | 8.0/10 | Service, ports, policies, verifier, sender, and event hook responsibilities are small and discoverable; `ensureUserForIdentity` remains a multi-concern orchestration hotspot. |
| Correctness & robustness               | 8.0/10 | OTP verification and step-up continuation semantics are now atomic store contracts with focused tests; user creation/linking and sent-but-undelivered OTP cleanup remain caller-sensitive. |
| Security                               | 8.0/10 | Strong random tokens, HMAC OTP hashes, conservative linking, opaque step-up continuations, and no raw secret events; session validation/revocation and stronger store atomicity remain application-owned. |
| Test effectiveness                     | 8.0/10 | Tests cover core happy paths, negative paths, replay resistance, step-up tampering/reuse, event safety, and adapter behavior without live network calls. |
| Change safety & backward compatibility | 7.5/10 | README documents breaking changes since `v0.1.0`, and contract tests protect key public flows; no semantic versioning/changelog discipline beyond README yet. |
| Operability & observability            | 7.5/10 | Auth audit hooks expose safe event metadata, but session lifecycle, metrics/tracing, and failure counters are intentionally left to downstream applications. |
| Clarity & developer experience         | 9.0/10 | README, examples, names, and package entrypoints are clear; store responsibilities are explicit. |
| Extensibility                          | 8.0/10 | Custom primary methods, step-up policies, linking policies, event hooks, and separate adapters support extension without framework coupling. |
| Overall                                | 8.0/10 | Target mean is met with remaining improvement work concentrated in lifecycle contracts, operational checks, and release discipline. |

Confidence: high

## Findings by severity
### Critical
- None found.

### High
- None found.

### Medium
- User creation and identity linking are still a multi-call contract that downstream stores must make safe under concurrency. `ensureUserForIdentity` performs `FindUserByIdentity`, `FindUserByEmail`, conditional `CreateUser`, and `UpsertIdentity` as separate calls in `service.go:224` through `service.go:247`, while `UserStore` exposes the same split operations in `types.go:79` through `types.go:84`. Observed fact: there is no single `FindOrCreateUserForIdentity` or transaction callback in the core contract. Inferred risk: a real SQL adapter must enforce unique constraints and retry handling correctly, or concurrent first login/link attempts can create duplicate users, lose an identity link, or surface avoidable errors.
- Session lifecycle remains only partially modeled. `issueSession` stores `SessionRecord` with a hashed token and expiry in `service.go:314` through `service.go:341`, and `SessionStore` only defines `SaveSession` in `types.go:96` through `types.go:98`. README correctly states that validation and revocation are application-owned at `README.md:164` through `README.md:165`. Inferred risk: every consuming application must separately design session lookup, expiry enforcement, revocation, cleanup, and logout semantics, which can lead to inconsistent security behavior across projects.

### Low
- OTP send failure leaves cleanup entirely to the caller. `StartEmailOTP` persists the challenge before sending email in `service.go:103` through `service.go:114`; if `SendOTP` fails, the valid challenge remains until the store cleanup policy described in `README.md:160` through `README.md:163` removes it. This is an acceptable library boundary, but a cleanup/delete hook or explicit doc note for send-failure challenges would reduce adapter mistakes.
- The quality gate is useful but narrow for authentication infrastructure. The Makefile runs gofmt, vet, and tests for core and adapter modules at `Makefile:10` through `Makefile:19`, and CI runs only `make finalize` at `.github/workflows/ci.yml:10` through `.github/workflows/ci.yml:18`. There is no configured race run, coverage threshold, vulnerability check, static security check, or module tidy check.
- Event hooks are safe but intentionally minimal. `AuthAuditEvent` exposes type, time, email, user ID, provider, and reason in `events.go:20` through `events.go:27`, and tests assert OTP codes are not leaked in `service_test.go:509` through `service_test.go:512`. The hook has no panic isolation, retry, delivery guarantee, metrics abstraction, or event ID, so production observability depends on downstream discipline.

## Hexagonal architecture verdict
The code is truly hexagonal for the current scope. The core package owns authentication orchestration and depends on small ports: `UserStore`, `OTPChallengeStore`, `StepUpContinuationStore`, `SessionStore`, `OTPSender`, `ExternalIdentityVerifier`, `PrimaryMethod`, `StepUpPolicy`, `AccountLinkingPolicy`, and `AuthEventHook`.

What is clean: core service code imports only standard library packages in `service.go:3` through `service.go:15`; Google verification is isolated in `adapters/googleidtoken/verifier.go`, and Resend delivery is isolated in `adapters/resendotp/sender.go`. Optional adapters are separate Go modules, so core consumers do not inherit Google or email-provider dependencies.

What leaks across boundaries: persistence-critical semantics still live partly in documentation and caller-owned stores. OTP verification and step-up continuation consumption now have strong atomic port methods, but user creation/linking and session validation/revocation still require downstream applications to supply the full consistency story. This is a conscious library boundary, not framework leakage, but it is the main remaining hexagonal contract risk.

## Test verdict
Covered well: email OTP creation, normalization, user/identity/session creation, wrong-code attempts, attempt persistence failure, sender failure, session store failure, concurrent valid OTP replay, expired/consumed/too-many-attempt OTP states, verified external identity, linking policy allow/deny, existing provider-subject login, custom primary methods, step-up continuation completion, expired/tampered/reused step-up continuations, and event hook safety are covered in `service_test.go:14` through `service_test.go:514`.

The public contract tests cover email OTP plus step-up continuation and custom primary method usage from an external package in `contract_test.go:13` through `contract_test.go:61`. Adapter tests cover Google audience configuration, invalid credential wrapping, claim mapping, Resend message construction, HTML escaping, custom subject, and send error propagation in `adapters/googleidtoken/verifier_test.go:12` through `adapters/googleidtoken/verifier_test.go:64` and `adapters/resendotp/sender_test.go:15` through `adapters/resendotp/sender_test.go:66`.

Weak areas: there are no race-mode tests, no coverage reporting, no real SQL adapter contract tests, and no tests around duplicate user/link conflict recovery because no concrete persistence adapter exists in this module. The tests are now confidence-building for the library contracts, but not a substitute for integration tests in consuming applications.

## Best next fixes
1. Add a transactional or conflict-aware user/identity linking contract, or document and test a concrete SQL implementation pattern with uniqueness and retry behavior.
2. Decide whether authflow should expose session validation/revocation ports or keep issuance-only scope with stronger examples and contract tests for downstream stores.
3. Expand CI with `go test -race`, coverage reporting, `go mod tidy` verification across modules, and a dependency vulnerability check.
4. Add a clear changelog/versioning policy for breaking public contract changes after `v0.1.0`.
5. Add optional send-failure cleanup semantics or stronger documentation for persisted-but-undelivered OTP challenges.

## Optional follow-up
Use `/home/aatu/projects/saas/authflow/.audits/codebase_audit_v2/remediation_backlog.md` for a small v3 hardening pass focused on the remaining below-8 dimensions, then rerun the audit with emphasis on persistence contracts, CI hardening, and session lifecycle scope.
