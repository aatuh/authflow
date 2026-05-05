# Backlog

Project: authflow hardening to mean audit score >= 8.0

Status legend:

- [ ] not done
- [x] done

## Epic E1 - Tighten Core Security Contracts [ ]

Description: Make the core authentication flow enforce replay resistance, linking trust, and step-up integrity through first-class contracts instead of downstream convention.

### Ticket E1-T1 - Add Atomic OTP Verification Contract [ ]

Description: Replace split OTP read, consume, and attempt update behavior with a store operation that atomically verifies challenge state and records the outcome.

Implementation rules:

- implement the ticket in the smallest sensible step
- define an atomic OTP store contract that prevents two valid submissions from issuing two sessions
- ensure invalid-code attempts cannot fail open when attempt persistence fails
- preserve typed errors for invalid, expired, consumed, and too-many-attempt states
- update in-memory tests to include concurrent valid verification and failed-attempt persistence behavior
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

Notes:

- This is likely a breaking API change for consumers implementing `OTPChallengeStore`.

### Ticket E1-T2 - Add Explicit Account Linking Policy [ ]

Description: Introduce a linking policy that decides whether a new verified identity may attach to an existing user by email.

Implementation rules:

- implement the ticket in the smallest sensible step
- default the linking policy conservatively for unknown providers and custom primary methods
- allow applications to opt into trusted-provider email linking explicitly
- return a typed error when linking is denied
- add tests for trusted linking, denied linking, and existing provider-subject login
- update README examples to show the policy decision point
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

### Ticket E1-T3 - Replace Caller-Provided Step-Up Completion With Continuations [ ]

Description: Redesign step-up so incomplete auth creates a server-owned continuation and completion requires that continuation rather than caller-provided user and identity data.

Implementation rules:

- implement the ticket in the smallest sensible step
- add continuation data that binds user, identity, completed factors, required factors, and expiry
- support either persisted opaque continuations or signed continuations with clear verification semantics
- ensure `CompleteStepUp` cannot mint a session from tampered user, identity, or factor state
- add tests for valid continuation completion, expired continuation, reused continuation, and tampered continuation
- update README MFA examples to use the new continuation flow
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

Notes:

- This is likely a breaking API change for current `CompleteStepUp` callers.

## Epic E2 - Decouple Product Data And Optional Dependencies [ ]

Description: Make the package more reusable by removing TilaFix profile fields from core auth data and reducing dependency impact for consumers that only need the core package.

### Ticket E2-T1 - Remove Product-Specific Fields From User [ ]

Description: Strip TilaFix owner-profile fields from `authflow.User` and document how applications should extend user profiles outside authflow.

Implementation rules:

- implement the ticket in the smallest sensible step
- keep only authentication-generic fields in `authflow.User`
- update tests, examples, and README snippets affected by the public type shape
- add documentation showing applications can keep product profile fields in their own user/profile tables
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

### Ticket E2-T2 - Split Or Isolate Optional Adapter Dependencies [ ]

Description: Reduce the dependency and supply-chain surface for projects that import only the core authflow package.

Implementation rules:

- implement the ticket in the smallest sensible step
- evaluate separate Go modules for `adapters/googleidtoken` and `adapters/resendotp`, or another concrete isolation strategy
- keep core package imports free of Google, Resend, api-toolkit, HTTP, and database packages
- update installation docs for core-only and adapter usage
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

## Epic E3 - Strengthen Tests And Adapter Confidence [ ]

Description: Expand tests around the behavior most likely to break security, integrations, or downstream compatibility.

### Ticket E3-T1 - Add Core Negative-Path Test Matrix [ ]

Description: Cover the missing OTP, identity, session, and policy failure paths in core tests.

Implementation rules:

- implement the ticket in the smallest sensible step
- test expired OTP, consumed OTP, max attempts, missing credentials, invalid identities, sender failures, and store failures
- ensure tests assert behavior rather than merely executing methods
- keep tests deterministic with injected clocks and fake stores
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

### Ticket E3-T2 - Add Adapter Tests Without Real Network Calls [ ]

Description: Add unit tests for Google and Resend adapters using fakes or injected clients so CI verifies adapter behavior without external calls.

Implementation rules:

- implement the ticket in the smallest sensible step
- do not call real Google or Resend services in tests
- test Google audience configuration, invalid credential wrapping, and claim mapping where feasible
- test Resend sender configuration, subject defaults, escaping, recipient handling, and error propagation
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

### Ticket E3-T3 - Add Public Contract And Compatibility Tests [ ]

Description: Add tests or examples that protect the reusable public API and document breaking-change expectations.

Implementation rules:

- implement the ticket in the smallest sensible step
- add compile-time example tests for email OTP, Google verifier wiring, custom primary methods, and step-up continuation usage
- document any breaking changes since `v0.1.0` in README or a changelog
- ensure examples do not require live credentials or real databases
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

## Epic E4 - Improve Operability And Documentation [ ]

Description: Make auth events, responsibilities, and downstream implementation requirements explicit enough for other projects to operate the package safely.

### Ticket E4-T1 - Add Auth Event Hooks [ ]

Description: Provide optional hooks for applications to observe important auth events without logging secrets or coupling the core to a logging framework.

Implementation rules:

- implement the ticket in the smallest sensible step
- expose events for OTP started, OTP failed, OTP verified, identity linked, session issued, step-up required, and step-up completed
- do not include raw OTP codes, credentials, or session tokens in event payloads
- add tests proving hooks are called on success and failure paths
- update README to show safe logging or audit integration
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

### Ticket E4-T2 - Document Store Semantics And Security Responsibilities [ ]

Description: Update docs so downstream projects know exactly what the stores must guarantee and what remains application-owned.

Implementation rules:

- implement the ticket in the smallest sensible step
- document OTP atomicity, challenge cleanup, session validation, revocation, token storage, linking policy, and step-up continuation handling
- include notes for HTTP-only cookie usage without making the core depend on HTTP
- include guidance for fake senders and fake verifiers in tests
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete
