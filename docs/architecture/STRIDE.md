# STRIDE and abuse-case assessment — G2

Version 1.0 · 26.12.2026 · Qualitative design review, not an independent penetration test or formal risk assessment.

Risk labels are engineering priorities for this demo: **High** means a direct path to cross-user disclosure or an authorization bypass; **Medium** means a material trust, availability, audit, or privacy failure; **Low** means limited impact within the synthetic local scope. Likelihood is not statistically measured. Re-score against the real environment before production.

| STRIDE | Abuse case | Primary assets / boundary | Initial risk | Required design control | Verification |
|---|---|---|---|---|---|
| Spoofing | Anonymous or forged browser identity reaches a protected route | Session / TB-1 | High | Opaque server-side session; cookie only; no client identity headers; uniform unauthenticated response | M01, M06, M07 |
| Spoofing | Valid but unrelated workload certificate calls PDP | Caller registry / TB-3 | High | Exact URI SAN + trusted CA/EKU + static caller scope; cert validity alone is insufficient | M03, M05, M18 |
| Tampering | Browser changes owner, subject, caller, source IP, or forwarding headers | Resource facts / TB-1/TB-2 | High | Edge strips and rewrites headers; owner/version from PEP repository; principal from auth DB | M06, M08 |
| Tampering | PEP or attacker replays a decision for another request/resource/version | PDP response / TB-3/TB-5 | High | Per-call request ID; complete response binding; final scoped lookup; no cached decision | M08–M10 |
| Repudiation | A decision or enforcement event is missing or cannot be correlated | Audit / TB-4/TB-5 | Medium | PDP audit committed before ALLOW; PEP audit committed before DTO; shared request/decision IDs; no secrets | M15–M17 |
| Information disclosure | A foreign or missing order leaks through status/body/timing differences | Protected DTO / TB-1/TB-5 | High | Same 404 shape for foreign/missing; no DTO before audit; bounded generic errors | M01, M09, M17 |
| Information disclosure | Password, session token, certificate key, or DTO leaks into logs/errors/metrics | Credentials / all boundaries | High | Structured allowlisted audit schema; redaction; no body dumps; no high-cardinality secret labels | M17, M23 |
| Denial of service | Login hashing or oversized requests exhaust CPU/RAM | Auth runtime / TB-1/TB-4 | Medium | Request/body limits; bounded Argon2 workers; per-source in-process rate limit; per-account and shared/distributed throttling remain open | M21–M22 |
| Denial of service | PDP, DB, or audit outage causes fallback or unbounded waiting | Availability / TB-3–TB-5 | High | Fail-closed; short deadlines; no cached ALLOW; readiness; bounded queues; 503 without DTO | M13–M16, M21 |
| Elevation of privilege | A registered PEP abuses another namespace/action | Workload authority / TB-3 | High | Per-caller allowlist of namespace/action; deny by default; onboarding review; no wildcard caller | M05, M19 |
| Elevation of privilege | Route, method, health, reflection, or config bypasses the PEP | Public surface / TB-1/TB-2 | High | Exact route inventory; only GET protected order route; no public backend port; no reflection/admin | M19–M20 |
| Tampering / supply chain | Source, dependency, build tool, config, or PKI material is substituted | Build chain / TB-6 | Medium | Pinned tool versions/checksums; dependency review; SBOM; secret scanning; immutable release manifest | G1, M23 |

## Required abuse-case assertions

1. A→A and B→B return only each user's own synthetic view.
2. Anonymous requests return 401 and no protected data.
3. A→B and B→A return the same 404 response as a missing resource.
4. Spoofed `user_id`, `owner_id`, `caller_id`, `X-Forwarded-For`, and `Forwarded` do not change the verified subject, caller, or source provenance.
5. A valid certificate with the wrong caller scope cannot use `demo.orders/read_confirmation`.
6. A changed request ID, resource ID, owner, tenant, action, version, or caller in the PDP response is rejected by the PEP.
7. Confirmed logout prevents subsequent Check calls on every auth replica; a store outage is not interpreted as an active session.
8. PDP audit failure, PEP audit failure, or repository failure prevents the protected DTO from being returned.
9. No password, raw session token, private key, or protected DTO appears in logs, metrics, traces, or test evidence.
10. Only GET is available; HEAD, POST, PUT, PATCH, and DELETE cannot read or mutate the protected view.

## Residual risks and assumptions

- Edge and PEP are trusted enforcement components. A full compromise of either can expose data already available to that workload; PDP checks do not eliminate this risk.
- A stolen browser session remains a bearer credential until expiry or confirmed revocation. Browser/XSS compromise is outside the guarantee of this server-side design.
- Local TLS and a self-generated demo CA are engineering controls only, not certified Russian cryptographic protection.
- PostgreSQL durability, backup rollback, HA fencing, audit retention/WORM, SIEM and organizational incident response are not established by this design document.
- Independent design review, external legal review, formal threat assessment and authorized penetration testing remain unperformed.
