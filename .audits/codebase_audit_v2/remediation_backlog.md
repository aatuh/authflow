# Backlog

Project: authflow v3 hardening after codebase audit v2

Status legend:

- [ ] not done
- [x] done

## Epic E1 - Clarify Persistence And Session Contracts [ ]

Description: Reduce the remaining correctness and security risk in caller-owned persistence by tightening user linking and session lifecycle expectations.

### Ticket E1-T1 - Define Concurrent User Linking Semantics [ ]

Description: Decide and document how stores must handle concurrent first login and identity linking for the same email, provider, and subject.

Implementation rules:

- implement the ticket in the smallest sensible step
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

Notes:

- Use the v2 audit finding about `service.go:224` through `service.go:247` as the starting evidence.
- Prefer either a first-class atomic store method or precise required uniqueness/retry rules for adapters.

### Ticket E1-T2 - Add Conflict-Recovery Tests For Identity Linking [ ]

Description: Add focused tests that prove the chosen linking semantics behave correctly when create or upsert encounters an existing user or existing identity.

Implementation rules:

- implement the ticket in the smallest sensible step
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

Notes:

- Keep tests deterministic with fake stores; do not add a real database dependency unless the repository adopts one explicitly.

### Ticket E1-T3 - Set Session Lifecycle Scope [ ]

Description: Decide whether authflow remains issuance-only or adds validation and revocation ports, then update docs and tests to lock that contract.

Implementation rules:

- implement the ticket in the smallest sensible step
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

Notes:

- If scope remains issuance-only, add stronger downstream implementation examples for validation, expiry, revocation, logout, and cleanup.

## Epic E2 - Strengthen Repository Quality Gates [ ]

Description: Raise change safety by expanding the existing `make finalize` gate with checks that matter for authentication libraries.

### Ticket E2-T1 - Add Race And Coverage Checks [ ]

Description: Add a documented command or Makefile target that runs race-mode tests and reports coverage for core and adapter modules where practical.

Implementation rules:

- implement the ticket in the smallest sensible step
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

Notes:

- Keep the default local workflow reasonably fast; use a separate target if race checks are too slow for every edit.

### Ticket E2-T2 - Add Module Hygiene And Vulnerability Checks [ ]

Description: Add safe checks for `go mod tidy` drift and dependency vulnerabilities across the root module and adapter modules.

Implementation rules:

- implement the ticket in the smallest sensible step
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

Notes:

- Prefer documented, reproducible commands over ad hoc CI-only behavior.

### Ticket E2-T3 - Wire The Stronger Gate Into CI [ ]

Description: Update the GitHub Actions workflow to run the expanded quality gate or a clearly named CI target.

Implementation rules:

- implement the ticket in the smallest sensible step
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

Notes:

- Keep root `make finalize` as the preferred per-ticket gate unless the repository explicitly splits local and CI gates.

## Epic E3 - Improve Release And Operational Discipline [ ]

Description: Make future public contract changes easier to evaluate, adopt, and operate safely.

### Ticket E3-T1 - Add Changelog Or Release Notes Discipline [ ]

Description: Add a lightweight changelog or release notes file that records public API changes and migration notes after `v0.1.0`.

Implementation rules:

- implement the ticket in the smallest sensible step
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

Notes:

- Do not create a release as part of this ticket unless explicitly requested.

### Ticket E3-T2 - Document OTP Send-Failure Cleanup Expectations [ ]

Description: Clarify what should happen to a saved OTP challenge when email delivery fails after persistence succeeds.

Implementation rules:

- implement the ticket in the smallest sensible step
- run `make finalize` after completing the ticket, or an equivalent quality toolkit if `make finalize` is unavailable
- ensure the quality check covers testing, formatting, linting, and other relevant validation for the repository
- create a git commit immediately after the ticket is complete
- use Conventional Commits style for the commit message
- update the ticket checkmark from `[ ]` to `[x]` only after the ticket is actually complete
- update the epic checkmark from `[ ]` to `[x]` only when all child tickets are complete

Notes:

- Keep this documentation aligned with the final decision on whether authflow adds a delete/invalidate hook.
