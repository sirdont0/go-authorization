# ADR-0001: Separate PDP from the business PEP

Status: Accepted · 26.12.2026

## Context

The original exercise contains two synthetic customers and two orders. Authorization must be independently integrable, while order ownership and contents remain owned by the business service. A monolith or shared repository would make it too easy to bypass the policy boundary or grant the PDP access to business data.

## Decision

Use two independently built Go services in one initial Go module:

- `auth-service`: local demo identity, opaque sessions, caller registry, explicit policy/PDP, primary auth store and PDP decision audit.
- `demo-orders-service`: authoritative order repository, PEP, final owner-scoped lookup and independent enforcement audit.

A minimal edge is the only public entry point. The PDP never queries the orders repository; the PEP never queries auth tables. A second test PEP will prove that the contract is reusable.

## Alternatives considered

- Single monolith: simpler deployment, but weaker demonstration of the integration boundary and independent PEP/PDP ownership.
- Shared database: rejected because it couples ownership and creates cross-service privilege paths.
- Full IAM/authorization platform: rejected for v1 because the assignment has one local identity source and one owner predicate; it adds administration and policy lifecycle without a demonstrated need.

## Consequences

Two network hops and two audit sinks are required. The PEP and edge are trusted components; compromise of either is not solved by the PDP. Future integrations must onboard a distinct workload identity and scope. The initial module path remains a placeholder until a repository is approved.
