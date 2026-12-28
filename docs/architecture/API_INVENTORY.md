# External and internal interface inventory — G2

Version 1.0 · 26.12.2026 · Contract baseline. Implemented listeners and routes remain pending G5–G7.

## Listeners

| Component | Listener / exposure | Peer authentication | Purpose |
|---|---|---|---|
| Demo edge | Public `:8443` in local Compose; only published port | Browser TLS; local demo CA | Same-origin browser entry point and route dispatch |
| Auth public ingress | Private `:8443` | mTLS, exact edge URI SAN | Login/logout only |
| Orders PEP ingress | Private `:8443` | mTLS, exact edge URI SAN | Read-only confirmation view |
| Auth PDP gRPC | Private `:9443` | mTLS, exact orders PEP URI SAN + caller registry | `authz.v1.AuthorizationService/Check` |
| Health/readiness | Private loopback or internal-only listener, finalized at G5 | Network isolation; no auth bypass | Liveness/readiness only |
| Auth PostgreSQL | Private DB network | Separate runtime and migration roles | Users, sessions, caller registry, policy version, PDP decision audit |
| PEP audit store | Private DB/network or dedicated durable sink | PEP-specific credential | Enforcement audit; no access from auth-service |

Ports are logical design values. Actual Compose mappings and bind addresses must be verified at G5 before claiming this inventory is implemented.

## HTTP routes

| Service | Method + path | Auth | Expected outcome | Side effects |
|---|---|---|---|---|
| Auth | `POST /v1/login` | No existing session; valid Origin and JSON | `204` + Secure/HttpOnly/SameSite=Strict host-only cookie; uniform `401` on invalid credentials | Creates a new opaque session and decision/audit record |
| Auth | `POST /v1/logout` | Session cookie | `204` only after confirmed revocation; cookie cleared | Revokes current session; idempotent if absent/already revoked |
| Orders | `GET /v1/orders/{order_id}/confirmation` | Session cookie | `200` own view; `401` anonymous; same `404` for foreign/missing; `503` on dependency/audit error | PDP decision and PEP enforcement audit only; no order mutation |

No public PDP endpoint, HEAD route, mutation endpoint, admin API, reflection, debug, or public health route is defined. `GET` is the only allowed method for the protected resource.

## gRPC contract and metadata

- Package/service: `authz.v1.AuthorizationService/Check`.
- Caller: verified peer certificate URI SAN mapped to a static caller registry entry.
- Session: one `x-session-token` metadata value; maximum length and duplicate metadata handling are enforced by the server. It is never part of protobuf, logs, traces, metrics, or error text.
- Request: server-generated request ID, typed action, namespace, resource ID, owner subject, tenant and resource version from the PEP's repository.
- Response: explicit ALLOW/DENY/UNAUTHENTICATED, decision ID, verified subject where authenticated, policy version, timestamp and full binding echo.
- Any missing/unknown enum, missing binding, mismatched binding, empty decision ID/policy version, invalid timestamp, transport error, or deadline is a deny/no-data condition at the PEP.

## Contract compatibility

Protobuf source is under `api/proto`; `buf lint` and `buf build` are required in `make contracts-check`. OpenAPI 3.1 JSON contracts are under `api/openapi`; dependency-free semantic checks verify paths, methods, security schemes, response codes and strict schemas. Once v1 is released, breaking changes require a new API major or an explicitly versioned migration; reserve removed protobuf field numbers/names and gate changes with `buf breaking` against the last released schema.
