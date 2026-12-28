# Integrating a new PEP — v1 design guide

The implemented local reference SDK is `sdk/pep` (New, Check, Close, NewRequestID); the demo PEP uses it and `make test-sdk-live` exercises a separate workload namespace. No public module or production SDK release yet.

## Onboarding

1. Give the workload a unique certificate URI SAN and record it in the auth-service caller registry. Do not share the orders PEP identity.
2. Register only the exact resource namespace and actions required by the workload. Wildcards are not accepted.
3. Keep the business repository authoritative for resource ownership, tenant and version. Never accept these facts from a browser or another untrusted caller.
4. Establish mTLS to the private PDP listener using the approved trust roots and verify the auth server SAN. No plaintext or insecure fallback is available.
5. Generate a fresh cryptographically random request ID for every Check call. Send the opaque user session only in one `x-session-token` metadata value; do not log it.
6. Call `authz.v1.AuthorizationService/Check` with action and trusted resource context under a bounded deadline.
7. Accept ALLOW only when decision, subject, policy version, timestamp and every binding field match the exact call. Unknown enum values, missing fields, mismatches, transport errors and deadlines are deny/no-data outcomes.
8. Perform a final owner-scoped read against the same resource version. If the version changed, deny and retry only as a new authorization request.
9. Commit the PEP enforcement audit before returning protected data. Do not cache ALLOW or reuse a decision for another request.
10. Add positive, negative, replay, stale-version, invalid-certificate, audit-failure and dependency-outage tests for the new caller.

## Caller registry entry

Each caller entry contains a stable `caller_id`, exact URI SAN, enabled state, allowed namespaces, allowed actions and an owner. A new caller is disabled until its certificate and policy have been reviewed. Disabling a caller must affect new Check calls, including calls over an already-established HTTP/2 connection.

The private server requires `TLS_CLIENT_CRL_FILE`: a signed, current full direct-issuer CRL for each configured workload CA. Certificate serial revocation is enforced at handshake and on every inbound Check, including an established connection, after the next one-second refresh on active ingress. Do not rely on this control for server-certificate revocation in SDK/edge clients; that remains a deployment prerequisite. See [OPERATIONS](OPERATIONS.md) for the restricted CRL profile and distribution requirements.

## Error handling

The PDP never returns implicit allow. The PEP maps `DECISION_UNAUTHENTICATED` to HTTP 401, an authenticated resource denial to the same HTTP 404 as a missing resource, and transport/store/audit/protocol failures to HTTP 503. A missing or unknown decision/binding is a protocol failure, not a denial that can be ignored.

## Versioning

Use the `authz.v1` package and the published OpenAPI v1 documents. Additive protobuf fields may be compatible; remove/rename only with reserved field numbers and names and a `buf breaking` check against the last released schema. A change to decision semantics, session metadata, owner facts or error mapping requires a new reviewed contract version and regression suite.
