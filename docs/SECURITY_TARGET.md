# Security target draft — project 1

Status: engineering draft · 26.12.2026 · Not a Common Criteria Security Target and not an OУД assessment.

> Historical design snapshot: the table below records the evidence plan at the time this draft was written. Its `Evidence planned` column is not the current execution status. Actual implementation outcomes, failed gates and remaining work are maintained in [VERIFICATION](VERIFICATION.md) and [IMPLEMENTATION_HISTORY](IMPLEMENTATION_HISTORY.md).

## System under consideration

For this coursework acceptance, the system under consideration includes the auth-service (identity/session/PDP), demo-orders-service (PEP and order ownership), the demo edge, API contracts, configuration, auth persistence, PEP audit sink and the local PKI used to connect these components. The browser, host OS, Docker engine, PostgreSQL engine and build host are assumed operational-environment components for the local demo, but their security is not thereby proven. A formal evaluator must decide the actual TOE boundary and whether any of these components must be included.

## Security problem

The protected asset is the synthetic confirmation-view data for each demo customer. The principal threats are anonymous access, BOLA/cross-owner disclosure, forged user/workload identity, stale/replayed PDP decisions, session resurrection after logout, missing audit, transport trust failure, resource exhaustion and supply-chain substitution. See [DFD](architecture/DFD.md), [STRIDE](architecture/STRIDE.md) and [THREAT_MODEL](../THREAT_MODEL.md).

## Security objectives

- O-IDENTITY: establish a browser subject only from a valid server-side session and a workload caller only from verified mTLS peer identity.
- O-AUTHZ: permit only active sessions and registered workloads scoped to the requested namespace/action, with owner equality and deny by default.
- O-ENFORCEMENT: apply a decision only to the exact request/resource/version/action and perform final owner-scoped lookup in the PEP.
- O-AUDIT: commit the PDP decision audit before ALLOW and PEP enforcement audit before protected DTO release.
- O-FAILURE: timeout, unknown status, DB/repository/audit failure or invalid trust produces no protected DTO.
- O-DATA: keep auth data and business data under separate service ownership and prevent secret/payload logging.
- O-CHANGE: version contracts, policy and artifacts; review security-sensitive changes and preserve reproducible evidence.

## Operational assumptions

1. The edge and PEP are trusted components, correctly configured and not compromised.
2. The local CA and private keys are synthetic, ephemeral and never reused in production.
3. The auth database primary is authoritative; no stale replica or cache is used for session decisions.
4. The orders repository is authoritative for owner and resource version.
5. All demo users, orders and credentials are synthetic; no real customer data is processed.
6. A production operator will determine actual legal applicability, data classification, KИИ/ИСПДн status, crypto requirements, TOE and evaluation scope.

## Security functional requirements and evidence

| Requirement | Security function | Initial evidence plan (not execution status) |
|---|---|---|
| SFR-01 | Session authentication and revocation | T01–T12, M07/M11/M12 |
| SFR-02 | Workload authentication and scoped authorization | M03–M06/M18 |
| SFR-03 | Owner-based resource authorization | T01–T07, M01/M08/M09 |
| SFR-04 | Decision binding and replay resistance | M08–M10 |
| SFR-05 | Mandatory audit before protected response | T15–T17, M15–M17 |
| SFR-06 | Fail-closed dependency and resource handling | M13/M14/M21/M22 |
| SFR-07 | Secure configuration and supply-chain evidence | G1, M19/M23 |

The planned test identifiers above were the design-time mapping. Their current results must be read from the verification record, including PARTIAL and NOT RUN gates. This draft does not assign assurance components, claim a certification level, or prove compliance with 757-П, ГОСТ or any regulator.
