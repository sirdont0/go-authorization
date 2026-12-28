# ADR-0007: Same-origin edge and host-only browser session

Status: Accepted · 26.12.2026

## Context

The browser needs one cookie scope for login/logout and the protected orders view. Backend services must not be directly reachable from the public network, and the PEP must know that forwarding metadata came from the edge.

## Decision

Expose one local HTTPS edge. It routes only the exact auth and orders paths and uses separate mTLS client identities for the private auth and orders ingress listeners. It strips inbound forwarding, proxy-authentication, client-address, client-certificate and identity headers (including `Forwarded`, `X-Forwarded-*`, `X-User-*`, `X-Actor-*`, `X-Caller-*`, `X-Remote-User`, and common proxy client-IP headers), then creates a single trusted source-address value and request correlation ID. Backend listeners accept only the edge identity. The configured public origin must be a canonical HTTPS origin without userinfo, path, query or fragment; request Host and Origin values are normalized before comparison, and ambiguous multiple Origin headers are rejected. The session cookie is Secure, HttpOnly, SameSite=Strict, Path=/ and has no Domain attribute. Unsafe browser methods require a valid Origin matching the configured origin; no CORS wildcard is enabled.

## Alternatives considered

- Browser calls to each service on different origins: rejected for v1 due to cookie/CORS complexity.
- Browser-supplied identity header: rejected as an untrusted principal source.
- Public backend ports: rejected because they would bypass edge controls.
- Shared cookie domain across products: rejected; other products use their own BFF/IdP integration profile.

## Consequences

The edge is a trusted security component and must be included in route inventory, TLS review and deployment tests. Cross-origin SPA integration requires a separate design and must not broaden cookie scope by default.
