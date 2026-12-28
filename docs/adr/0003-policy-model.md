# ADR-0003: Explicit typed policy for v1

Status: Accepted · 26.12.2026

## Context

The only v1 permission is reading a confirmation view when the authenticated subject owns the resource and the calling PEP is allowed to request that action in the resource namespace. There are no groups, delegated relationships or dynamic policy administrators.

## Decision

Implement one explicit, typed Go policy in the PDP. ALLOW requires all of the following: valid unexpired unrevoked session; active user; verified and enabled workload; caller allowlist includes `demo.orders/read_confirmation`; resource namespace and tenant are allowed; owner subject equals the session subject; resource version is valid. All other cases deny. No public policy CRUD exists. Policy has an explicit version included in every response and audit event.

## Alternatives considered

- Casbin: useful if role/ABAC rules expand; not justified by one predicate.
- OpenFGA/SpiceDB: appropriate for shared relationship graphs, but would create a second relationship authority requiring read-after-write and consistency controls.
- OPA/Rego: valuable for richer context policies; unnecessary policy language and bundle lifecycle for v1.

## Consequences

The policy is easy to review and test exhaustively. Adding role hierarchies, delegated access, multi-tenant relationships or external policy administration requires a new ADR and model/consistency tests rather than silently extending ad hoc conditionals.
