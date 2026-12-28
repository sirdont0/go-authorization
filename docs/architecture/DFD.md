# Data-flow diagram and trust boundaries — G2

Version 1.0 · 26.12.2026 · Design baseline for the synthetic, read-only confirmation-view flow.

## Scope

The system protects a read-only projection for two synthetic users and two synthetic orders. It does not create or receive financial electronic messages, collect consent, sign, submit, execute, settle, reconcile, or notify about a financial operation. Any such capability changes the threat and regulatory scope and requires a new review before implementation.

## Context and containers

```mermaid
flowchart LR
    B[Untrusted browser] -->|HTTPS / session cookie| E[Demo edge]
    E -->|mTLS: edge workload| AP[Auth public ingress]
    E -->|mTLS: edge workload| OP[Orders PEP ingress]
    OP -->|gRPC / mTLS / x-session-token metadata| PDP[Auth PDP]
    PDP -->|primary transaction| ADB[(Auth PostgreSQL)]
    OP -->|owner + version read| OR[(Orders authoritative repository)]
    OP -->|mandatory enforcement event| OAUD[(Orders audit sink)]
    PDP -->|decision event in same transaction| ADB
    PKI[Test CA / trust bundles] -. issues .-> E
    PKI -. issues .-> AP
    PKI -. issues .-> OP
    PKI -. issues .-> PDP
    DEV[Developer / pinned build chain] -->|source, config, artifacts| E
    DEV -->|source, config, artifacts| OP
    DEV -->|source, config, artifacts| PDP
```

The edge terminates browser TLS and is the only published listener. Its upstream connections use distinct mTLS identities. The auth service has separate public-HTTP and private-gRPC listeners. The orders service has a private backend-HTTP listener. The PDP never connects to the orders repository; the PEP never connects to the auth database.

## Trust boundaries

| Boundary | Untrusted input / risk | Required control | Evidence |
|---|---|---|---|
| TB-1 browser → edge | Cookie, URL, body, method, Origin, arbitrary headers, client IP claims | TLS; bounded parsing; strict routes; Origin checks on unsafe methods; strip all inbound identity/forwarding headers; no credential logging | M01, M06, M07, M21 |
| TB-2 edge → public backend ingress | Network peer and forwarded source metadata | mTLS; exact edge URI SAN; separate ingress allowlist; edge overwrites request/correlation/source headers; no direct published backend ports | M03, M04, M06, M19 |
| TB-3 orders PEP → auth PDP | Session bearer metadata and resource facts | mTLS; exact workload URI SAN; caller registry and action/namespace scope; deadline; bounded metadata; typed request; no plaintext fallback | M03–M08, M14, M18 |
| TB-4 auth PDP → auth PostgreSQL | Credentials, sessions, policy, decision audit | Primary reads; least-privilege runtime role; parameterized SQL; transactions; migration role separate; no session cache | M07, M11–M13, M15 |
| TB-5 orders PEP → order repository / audit | Owner/version facts and protected DTO | PEP is sole owner; immutable fixture for demo; final scoped lookup after decision; audit commit before serialization | M08–M10, M16–M17 |
| TB-6 build/operator → runtime | Source, toolchain, dependencies, config, certificates | Pinned toolchain; reviewed dependencies; no secrets in Git/image; least privilege; checksums/SBOM; explicit certificate rotation | G1, M18, M23 |

## Identity and data provenance

- **Browser subject:** derived only from a valid opaque session token resolved by auth-service. `user_id`, `owner_id`, `caller_id`, and identity headers from the browser are ignored.
- **Workload caller:** derived from the verified client certificate's URI SAN and mapped through the auth service's static, reviewed registry. Common Name, IP address, request field, and certificate trust alone do not grant permission.
- **Resource owner/version:** read by the PEP from its own authoritative repository. The browser cannot supply these facts. The PDP trusts only a registered PEP for its namespace/action scope.
- **Source address:** captured at the edge's network boundary and overwritten into a single trusted header. The PEP accepts it only on an mTLS-authenticated edge connection; raw client forwarding headers are discarded.
- **Audit identity:** actor is returned by the PDP only after session validation; caller is from the mTLS registry; request and decision IDs are generated server-side. User-Agent is optional untrusted descriptive metadata, not a device identity.

## Security-critical sequence

1. Browser sends `GET /v1/orders/{id}/confirmation` with the host-only session cookie.
2. Edge applies route, method, size, timeout and header-sanitization policy, then forwards over mTLS.
3. PEP rejects an absent cookie before reading protected content. It resolves the order's owner and version from its own repository without returning the DTO.
4. PEP calls `Authorization.Check` over mTLS. The opaque token is carried only in `x-session-token` metadata. Caller identity is extracted from TLS, not the protobuf message.
5. PDP validates the caller scope, session digest/expiry/revocation, account state and policy. It commits the decision audit before returning an ALLOW.
6. PEP validates the complete response binding against the exact request and current repository version. It performs a final owner-scoped lookup and commits its own enforcement audit.
7. Only then does PEP serialize the minimal `read_only` DTO. Any unknown decision, mismatch, timeout, repository error or audit failure returns no protected DTO.

## Explicitly absent flows

- No browser-to-PDP authorization endpoint.
- No user identity or owner fact supplied by the browser.
- No shared business/auth database or PDP access to order contents.
- No cached ALLOW, stale replica read, asynchronous audit, or fail-open fallback.
- No public gRPC reflection, policy CRUD, debug endpoint, mutation route, or direct backend port.
- No real IdP, ESIA/UBS/biometrics, signing, execution, or external financial message flow.
