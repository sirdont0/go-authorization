# ADR-0002: Opaque server-side browser sessions

Status: Accepted · 26.12.2026

## Context

The demo needs prompt logout and immediate visibility of revocation across auth replicas. A self-contained JWT would introduce signing-key rotation, audience and stale-revocation semantics without providing a needed capability.

## Decision

Use a cryptographically random opaque bearer token in a Secure, HttpOnly, SameSite=Strict, host-only cookie. Store only SHA-256(token) in the primary auth database, with account ID, creation time, absolute expiry and revoked state. The absolute TTL is 30 minutes for the demo. Every PDP Check reads the primary store; no positive session cache is allowed. Login uses Argon2id with independent salts, dummy verification for unknown users, bounded input and bounded hashing concurrency.

The raw token is passed from PEP to PDP only as one `x-session-token` gRPC metadata value over mTLS. It is never placed in protobuf, URL, audit or logs.

## Alternatives considered

- JWT: rejected for v1 because immediate revoke would still require state or short lifetimes and key lifecycle.
- OAuth/OIDC: not implemented from scratch; consider a mature external IdP/authorization server only when a real federation requirement exists.
- Redis/Valkey: not an authoritative session store because eviction/failover/replication lag would need additional consistency proof.

## Consequences

Each Check requires a primary DB read. DB unavailability means no access. Confirmed logout is the revocation linearization point; already-running read-only requests may finish under the explicitly documented request lifecycle. Backup restore must invalidate old sessions before traffic is re-enabled.
