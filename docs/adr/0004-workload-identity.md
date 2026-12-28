# ADR-0004: mTLS peer identity plus explicit caller scope

Status: Accepted · 26.12.2026

## Context

The PEP must be authenticated independently of the end-user session. A trusted CA alone is insufficient: another service with a valid certificate must not inherit the orders PEP's permission.

## Decision

Use TLS 1.3 where supported by the selected runtime profile, mutual certificate verification on private listeners, explicit trust roots, server SAN verification and exact client URI SAN allowlisting. Map the URI SAN to a static registry record with enabled state and namespace/action scopes. Extract the identity only from the verified TLS peer context. No plaintext fallback, Common Name matching, caller header or wildcard registry entry.

The edge has a separate client identity for public backend ingress. The orders PEP has its own client identity for PDP Check. The auth public and gRPC listeners are distinct and have different allowlists. Health/readiness has no authorization bypass and is not published.

## Alternatives considered

- Shared API key: rejected because it is replayable, difficult to scope and rotate safely.
- JWT workload assertion: unnecessary when the private transport already supports verified mTLS peer identity.
- SPIFFE/SPIRE: future production candidate for short-lived workload identities; not required for two local processes.
- Service mesh: rejected for the local demo because it adds control-plane complexity without improving the testable trust contract.

## Consequences

TLS session tickets/resumption are disabled in the reference Go profiles. On every inbound HTTP/gRPC authorization request, the previously verified chain must still be within its validity interval, identify exactly one URI SAN, and pass the current client CRL check. The same check is required during private TLS handshakes. The CRL bundle is operator-supplied (one signed complete direct-issuer CRL per trust anchor), re-read on active ingress at one-second intervals, fail closed on invalid/missing/stale lists, and rejects lower or conflicting list numbers within a running process. No network fetching or trust-anchor reload is performed. Already-running requests are not retroactively cancelled. A valid cert is authentication, not authorization.

Local test PKI trust replacement is a downtime operation; separate test roots and live TLS handshakes verify that an old root/client certificate is no longer accepted by a new trust configuration. Live HTTP/gRPC tests also verify client certificate revocation on established connections and new handshakes after publishing a signed CRL. Intermediate/delta/indirect CRLs, persistent anti-rollback across restart, multi-instance distribution, client-side verification of server revocation, public browser CRL/OCSP, hot trust rotation and operational key protection remain open production gates. Standard Go TLS is not certified Russian cryptographic protection.
