# Go Authorization

[![CI](https://github.com/sirdont0/go-authorization/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sirdont0/go-authorization/actions/workflows/ci.yml)

Учебный Go-сервис: **аутентифицированный клиент может открыть экран подтверждения только своего поручения**. Сценарий опирается на пункты 1.10–1.11 Положения Банка России № 757-П.

> **Статус:** учебный локальный стенд. Три сценария задания проверены на синтетических данных. Расширенные проверки безопасности и производительности закрыты частично. Это не промышленный сервис авторизации и не подтверждение нормативного соответствия или сертификации.

## Обзор модуля

| Раздел | Как начать |
| --- | --- |
| Запуск | `make tools`, затем `make run` |
| Проверка | `make verify` при запущенном локальном стенде |
| Документация | [Спецификация](SPEC.md) · [Указатель](docs/README.md) |

**Модули:** Go Authorization · [Go MPC Signing](https://github.com/sirdont0/go-mpc-signing) · [Go Sepolia Ledger](https://github.com/sirdont0/go-sepolia-ledger)

## Assignment scope

- Two pre-registered synthetic clients: `client-a` and `client-b`.
- Each client has one synthetic order.
- An authenticated owner can read only their own confirmation projection.
- An anonymous request is rejected.
- A different authenticated client is rejected without revealing whether the foreign order exists.
- The route is read-only. It does not sign, confirm, submit, or execute a financial instruction.

| Scenario | Expected result | Verification |
|---|---|---|
| Client A reads order A; client B reads order B | `200`, minimal read-only DTO | `make test-e2e` |
| Request without a valid session | `401`, no protected DTO | `make test-e2e` |
| A reads B or B reads A | `404`, same external response as an unknown order | `make test-e2e`, `make test-authorization-mutations` |

The assignment boundary and the exact applicability decisions for 757-P are documented in [Acceptance and regulatory mapping](docs/ACCEPTANCE.md). The detailed test results and open findings are in [Verification](docs/VERIFICATION.md).

## Architecture

```mermaid
flowchart LR
    C[Browser / synthetic client] -->|HTTPS, same origin| E[demo-edge]
    E -->|HTTPS + workload mTLS| O[demo-orders-service / PEP]
    E -->|HTTPS + workload mTLS| A[auth-service / PDP]
    O -->|gRPC + mTLS, scoped Check| A
    A -->|sessions, policy, PDP audit| DB[(PostgreSQL)]
    O -->|owner/version-scoped read| R[(Synthetic in-memory order repository)]
    O -->|bounded group append + fsync before DTO| PA[Local PEP audit JSONL]
```

The auth service is authoritative for user sessions, workload identity, and policy decisions. The orders service owns order metadata and performs the final owner- and version-scoped read. A successful PDP response alone is not enough to release data: the PEP validates the decision binding, repeats the scoped read, writes its own audit event, and only then returns the DTO.

## Important engineering decisions

- **PDP and PEP are separate.** Authentication and policy live in `auth-service`; business resource ownership and final enforcement live in `demo-orders-service`. This avoids making the authorization service the owner of business data.
- **Opaque server-side sessions, not self-contained JWTs.** Only a token digest is stored. Revocation and rotation are checked against PostgreSQL rather than relying on a local allow cache.
- **Explicit deny-by-default policy.** The decision binds subject, workload, namespace, action, resource, and version. mTLS authenticates a workload; it does not grant every permission to that workload.
- **Fail closed on dependencies and audit.** PDP, database, invalid decision, or PEP audit failure cannot produce a protected DTO.
- **Durable group commit, not best-effort async audit.** PEP audit admission is bounded; concurrent events may share one append and `fsync`, but every request waits for its batch to sync before its DTO is released. Queue saturation, write failure, or sync failure cannot produce a protected DTO.
- **Minimal scope.** The orders repository is synthetic and in-memory. No real customer onboarding, external identity provider, signing, financial-message processing, or financial execution is implemented.

The rationale and alternatives are recorded in the [ADRs](docs/adr/), [threat model](THREAT_MODEL.md), and [implementation history](docs/IMPLEMENTATION_HISTORY.md).

## Quick start

### Requirements

- macOS or Linux (`darwin`/`linux`, `arm64`/`amd64`)
- Docker Engine with Docker Compose
- Python 3, `make`, `curl`, and OpenSSL
- Network access for the first toolchain and security-tool bootstrap

### Run the local demo

From the repository root:

~~~sh
make tools
make run
~~~

The first command installs the pinned Go toolchain and security tools into user/project-local caches. The second creates `.env.local` with random synthetic credentials on first run (or reuses the existing file; mode `0600`), builds the local PostgreSQL image, generates a demo PKI, and starts the services. It prints the HTTPS endpoint when ready. Keep this terminal open.

In a second terminal:

~~~sh
make verify-local
~~~

The synthetic users are `client-a` and `client-b`; their generated passwords are stored only in `.env.local`. Do not copy them into issues, screenshots, logs, or documentation. Press Ctrl-C in the first terminal to stop the Go processes; run `make db-down` to stop PostgreSQL without deleting its volume.

## Verification commands

| Command | Purpose |
|---|---|
| `make check` | Pinned tool versions, contracts, formatting, vet, unit/race tests, build, SAST/SCA, secret scan, Trivy, SBOM, and negative tool fixtures |
| `make verify-local` | `make check` plus PostgreSQL integration, database TLS, assignment E2E/audit correlation, and live SDK workload tests |
| `make test-backup-restore` | Disposable database backup/restore and session rollback protection |
| `make test-resilience` | PDP/DB outage, fail-closed behavior, and recovery drill |
| `make test-authorization-mutations` | Confirms that PDP and PEP owner-check mutations are detected |
| `make test-postgres-hardening` | Fresh-cluster and container-hardening checks |
| `make fuzz` | Bounded fuzz runs for six security-sensitive parsers/boundaries |
| `make docs-check` | Checks local Markdown targets and heading anchors |

GitHub Actions runs `make verify-local` on pushes and pull requests targeting `main`. This includes the source security pipeline, documentation-link checks, PostgreSQL integration, DB TLS, assignment E2E/audit reconciliation, and the live SDK workload checks. Longer load, fuzz, DAST, and operational drills are documented separately; they are not all run on every push.

## Documentation

| Document | Purpose |
|---|---|
| [Original assignment, variant 1](docs/ORIGINAL_ASSIGNMENT.md) | Source requirements for the authorization exercise; variants 2 and 3 are not claimed by this repository |
| [Assignment acceptance](docs/ACCEPTANCE.md) | Original task scope, applicability of clauses 1.10–1.11, and the three acceptance scenarios |
| [Implementation history](docs/IMPLEMENTATION_HISTORY.md) | G0–G12 objectives, constraints, design choices, alternatives, tests, results, and remaining work |
| [Verification report](docs/VERIFICATION.md) | Reproducible commands, measured results, security findings, and open gates |
| [Evidence index](docs/evidence/README.md) | Sanitized summaries safe to keep in the repository; raw local evidence stays ignored |
| [Traceability matrix](TRACEABILITY.md) · [Regulatory analysis](REGULATORY.md) | Requirement applicability and mapping to controls, tests, and evidence |
| [API inventory](docs/architecture/API_INVENTORY.md) · [Threat model](THREAT_MODEL.md) · [DFD](docs/architecture/DFD.md) · [STRIDE](docs/architecture/STRIDE.md) | Implemented local interfaces and listeners, assets, trust boundaries, threats, and security invariants |
| [Architecture decisions](docs/adr/) | Rationale for service boundaries, sessions, policy, workload identity, revocation, audit, and edge design |
| [Integration guide](docs/INTEGRATION.md) · [Operations guide](docs/OPERATIONS.md) · [Security testing](SECURITY_TESTING.md) | Integration, local operations, and security verification procedures |
| [Research](RESEARCH.md) · [Implementation plan](IMPLEMENTATION_PLAN.md) · [Security target](docs/SECURITY_TARGET.md) | Background, staged plan, and explicitly non-certified security target |

## Repository map

| Path | Contents |
|---|---|
| `cmd/` | Auth service, orders service, edge, migration and local PKI binaries |
| `internal/auth/` | User authentication, sessions, policy and PostgreSQL persistence |
| `internal/orders/` | PEP, synthetic order repository and PEP audit sink |
| `internal/edge/` | Public HTTPS edge and trusted-header boundary |
| `sdk/pep/` | Typed Go client for the authorization decision API |
| `api/` and `gen/` | Versioned OpenAPI/Protobuf contracts and generated Go types |
| `deploy/` | Hardened PostgreSQL image, Compose and local-only PKI generation |
| `scripts/` | Bootstrap, verification, E2E, resilience, backup/restore and evidence helpers |
| `docs/adr/` | Architecture decision records |
| `docs/IMPLEMENTATION_HISTORY.md` | G0–G12 implementation chronology, choices, tests and limitations |
| [`docs/evidence/`](docs/evidence/README.md) | Sanitized, shareable test summaries; no raw local logs or credentials |

## Regulatory and production boundary

The exercise uses the fictional NFO and standard protection level stated in the assignment. It does not establish that a real company is an NFO of a particular type, that 152-FZ/187-FZ/СКЗИ requirements apply, or that the service meets all of 757-P. Clause 1.10.2 is relevant to the authentication/authorization function; integration-specific biometric/ESIA requirements are not implemented. Clause 1.11 logging is only partially represented: the demo records actor/action/outcome/correlation and trusted source IP, but not a complete device identity or production-grade immutable retention.

As of 28 December 2026, the changes in Bank of Russia Directive 7219-U are scheduled to take effect on 1 January 2027. The project records that future delta separately; it does not treat future-effective wording as already in force. See [ACCEPTANCE](docs/ACCEPTANCE.md) and [REGULATORY](REGULATORY.md).

## License and reuse

This repository is private and **no source-code license has been selected**. Do not redistribute or reuse the code outside the authorized review without written permission from the owner. A license must be chosen explicitly before any public release.
