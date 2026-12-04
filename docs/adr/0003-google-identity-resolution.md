# ADR 0003: Resolve Google accounts by issuer and subject

- Status: Accepted
- Date: 2026-12-04

## Context

Email addresses can change, may be shared across account records, and are not a safe
proof that a Google identity belongs to an existing password account. Google login also
must not create accounts as a side effect.

## Decision

Use the verified Google `(issuer, sub)` pair as the external identity key. Login only
authenticates an already-linked account. Registration creates a least-privileged,
onboarding-incomplete account only when the canonical email is unused; an existing
email collision is reported without changing either account. Linking requires an
authenticated PesaGuard session and explicit initiation. Canonical email and provider
identity uniqueness are enforced in the database, with account and identity projection
writes in one transaction.

## Consequences

Users with an existing password account must sign in first and link Google from account
security. Duplicate canonical emails in legacy data must be reviewed before the unique
index migration; the migration stops rather than merging accounts automatically.
