# ADR-0005: PostgreSQL primary as the session authority

Status: Accepted · 26.12.2026

## Context

Logout must take effect for new checks on every auth replica after the service reports success. A stale read replica or positive cache could allow a revoked token.

## Decision

Use PostgreSQL primary reads for session validation and transactional writes for session creation, revocation and PDP audit. No Redis, local cache, read replica or asynchronous replication is part of the authorization decision path. Runtime and migration roles are separate; runtime permissions are limited to required tables/operations. A confirmed revocation commit is the linearization point for subsequent checks.

## Alternatives considered

- Read replicas: rejected for authorization decisions until a proven consistency mechanism exists.
- Redis session cache: rejected because invalidation and failover semantics would add an unneeded authority.
- In-memory sessions: allowed only for unit tests, never for the default runnable demo.

## Consequences

The database is a critical dependency; failure returns unavailable and never ALLOW. HA, fencing, restore and backup rollback are outside the coursework baseline and remain production gates. Restored state must not revive previously revoked sessions.
