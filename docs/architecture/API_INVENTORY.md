# Interface inventory — implemented local demo

**Snapshot:** 28.12.2026 · **Contract version:** v1 · **Runtime profile:** single-host, synthetic data.

This document describes the interfaces that are implemented and exercised by the local demo. It is not a production network topology: application services run as local processes, while PostgreSQL is the only Compose container. All demo listeners bind to loopback; the edge is the browser-facing ingress, not an Internet-exposed endpoint.

## Runtime listeners and stores

| Component | Local bind / exposure | Peer authentication | Purpose and boundary |
|---|---|---|---|
| Demo edge | `127.0.0.1:8443` · HTTPS | Browser TLS with the local demo CA | Only browser-facing ingress; validates same-origin requests and forwards the allow-listed routes. Not exposed to the LAN or Internet by the demo launcher. |
| Auth HTTP | `127.0.0.1:8444` · HTTPS | Required client certificate; exact demo-edge URI SAN and revocation checks | Login/logout and private `/healthz`. Direct browser access is not part of the supported flow. |
| Orders PEP HTTP | `127.0.0.1:8445` · HTTPS | Required client certificate; exact demo-edge URI SAN and revocation checks | Read-only confirmation view and private `/healthz`; performs the final owner/version-scoped read. |
| Auth PDP gRPC | `127.0.0.1:9443` | mTLS; exact orders-PEP URI SAN, certificate checks and caller registry scope | `authz.v1.AuthorizationService/Check`; not routed through the browser edge. |
| PostgreSQL | Host `127.0.0.1:54329` → container `5432` | Separate migration and runtime database roles; TLS is verified in the dedicated DB-TLS profile | Users, sessions, caller registry, policy version, authentication audit and PDP decision audit. Compose publishes the database port only on loopback. |
| PEP audit | Host file `.local/pep-audit.jsonl` | Local filesystem permissions; opened by the Orders PEP process | Bounded queue and group-commit append-only JSONL sink; each event is acknowledged only after the batch `fsync` and before DTO release. It is not WORM/SIEM, has no central retention service, and is not a multi-process or multi-replica audit store. |

`scripts/dev-up.sh` builds and starts the three Go application processes on the host, generates the local demo PKI, and starts PostgreSQL through `deploy/compose.yaml`. The Compose file contains PostgreSQL only; it does not containerize the edge, auth service or orders service. The bind addresses above are the values exported by the local launcher, not portable production defaults.

The local demo deliberately uses the explicit loopback-only PostgreSQL plaintext override (`sslmode=disable`). Database TLS is tested separately with `make test-db-tls`; the production configuration path does not permit the plaintext override. Do not read the demo connection setting as a production recommendation.

## HTTP routes

| Public edge route | Backend | Authentication / checks | Expected outcome and side effects |
|---|---|---|---|
| `POST /v1/login` | Auth HTTP | Valid Origin and strict JSON; no existing session required | `204` with a Secure, HttpOnly, SameSite=Strict host-only session cookie; uniform `401` for invalid credentials. Creates an opaque server-side session and an authentication audit event (separate from PDP decision audit). |
| `POST /v1/logout` | Auth HTTP | Optional session cookie; Origin checks | `204` after confirmed revocation and cookie clearing. Revocation is idempotent when no valid session is supplied; an authentication audit event is recorded. No protected resource is returned. |
| `GET /v1/orders/{order_id}/confirmation` | Orders PEP | Session cookie; edge-to-backend mTLS; PDP decision binding; final owner/version-scoped read | `200` with the owner's minimal read-only DTO; `401` without a valid session; same external `404` for foreign and missing orders; `503` on dependency, invalid-decision or audit failure. No order mutation occurs. |

Backend `/healthz` handlers are private service health checks on the same mTLS-protected listeners; they are not exposed as public edge routes. The local launcher checks that the edge is accepting HTTPS by requesting an unsupported path and expecting `404`; this is a startup liveness smoke check, not a dedicated readiness endpoint. Unsupported methods are rejected. There is no public PDP HTTP endpoint, HEAD route, mutation/confirmation command, admin API, debug route or public health route.

## gRPC contract and metadata

- **Service:** `authz.v1.AuthorizationService/Check`.
- **Caller identity:** verified peer certificate URI SAN mapped to a static caller-registry entry; the caller's namespace/action/resource scope is checked separately from TLS authentication.
- **Session credential:** one `x-session-token` metadata value. Duplicate values and invalid/oversized tokens are rejected. The token is not part of the protobuf request and must not enter logs, traces, metrics or error text.
- **Request binding:** edge-generated request ID, validated and reused by the PEP (which generates a fallback if it is missing or malformed), plus typed action, namespace, resource ID, owner subject, tenant and resource version obtained from the PEP's repository. The authenticated user subject is derived by the auth service from the server-side session, not trusted from browser input.
- **Decision:** explicit ALLOW, DENY or UNAUTHENTICATED, with decision ID, verified subject when authenticated, policy version, timestamp and a binding echo for the request/resource/version.
- **PEP enforcement:** missing/unknown enums, incomplete or mismatched binding, empty decision ID/policy version, invalid timestamp, transport error, deadline, unavailable dependency or audit failure results in no protected DTO (fail closed).

## Contract compatibility

Protobuf source is under `api/proto`; `buf lint`, `buf build` and compatibility checks are part of `make contracts-check`. OpenAPI 3.1 JSON contracts are under `api/openapi`; dependency-free semantic checks verify paths, methods, security schemes, response codes and strict schemas. Once v1 is released, breaking changes require a new API major or an explicitly versioned migration; removed protobuf field numbers/names must be reserved and changes gated with `buf breaking` against the last released schema.

## Production boundary

The local topology is intentionally single-host and synthetic. Before production use, replace loopback demo PKI and process launch with an approved deployment/network model; define service discovery, certificate issuance/revocation/rotation, secret management, distributed rate limiting, HA/fencing, durable centralized audit/WORM/SIEM and retention; and validate the actual TOE, legal applicability and certified cryptographic profile. The current in-memory order repository and local PEP audit file are demo components, not production stores.
