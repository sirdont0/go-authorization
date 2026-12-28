# ADR-0006: Two mandatory audit gates before protected data

Status: Accepted · 26.12.2026

## Context

The design needs to distinguish a policy decision from actual enforcement and data delivery. A PDP-only event cannot prove that the PEP applied the decision; a PEP-only event cannot explain the PDP result.

## Decision

The PDP writes its decision event in the same transaction as the decision state and commits before returning ALLOW. The PEP writes its own enforcement event after validating the response and final scoped lookup but before serializing the protected DTO. The two events share request ID and decision ID, while retaining independent service ownership and outcomes.

If the PDP audit commit fails, it does not return ALLOW. If the PEP audit write fails, the PEP returns 503 and no DTO. For failures where a second sink was never reached, record only the event that actually occurred; do not fabricate a matching outcome. Events contain actor/caller, stage, action, outcome, UTC time, source provenance and correlation IDs, but never passwords, bearer tokens, keys or protected payloads.

The local PEP file writer uses a bounded admission queue and a short group-commit window. Multiple events may share one append and `fsync`, but each caller receives success only after the `fsync` covering its own event completes. Queue saturation is bounded by the caller's context; write or sync failure poisons the sink and fails both the current batch and queued requests. This is synchronous durability with batching, not best-effort asynchronous audit.

## Alternatives considered

- Best-effort asynchronous audit: rejected because the DTO could be released without the required event.
- Single shared audit DB: rejected because it collapses service ownership and creates cross-service write access.
- Treat PDP ALLOW as proof of delivery: rejected because it does not prove PEP enforcement.

## Consequences

Audit availability is on the protected-read critical path. The local demo does not prove WORM, retention, SIEM integration, multi-process file coordination or organizational compliance.
