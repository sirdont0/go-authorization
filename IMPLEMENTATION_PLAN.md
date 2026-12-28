# План реализации интегрируемого security-first auth-service (v2)

25.12.2026, актуализация статуса 28.12.2026. План ниже задаёт последовательность и требования, а не декларацию всех PASS. Фактические результаты — [VERIFICATION](docs/VERIFICATION.md), краткая приёмка — [ACCEPTANCE](docs/ACCEPTANCE.md). [SPEC](SPEC.md), [RESEARCH](RESEARCH.md), [REGULATORY](REGULATORY.md), [INTERSERVICE_SECURITY](INTERSERVICE_SECURITY.md), [SECURITY_TESTING](SECURITY_TESTING.md). Предыдущие G0–G10 и детальные T/X сохранены в docs/baseline-v1; действующая последовательность G0–G12 ниже. Исходное задание имеет приоритет.

## 1. Deliverables и архитектура

Реализация разделена на два backend Go-сервиса — `auth-service` (session/authentication/PDP) и `demo-orders-service` (orders/PEP) — и отдельный browser-facing `demo-edge` binary с same-origin HTTPS. Auth state хранится в отдельной PostgreSQL DB; учебные поручения находятся в собственном synthetic in-memory repository. Backend PEP→PDP взаимодействует по private mTLS gRPC. Для интеграции подготовлены versioned contracts и Go SDK, для проверки — evidence pack. Не строить полный IAM, production mesh, админку политик, payment execution, KYC или внешние финансовые интеграции. Главный инвариант: ни один защищённый DTO не выдан без verified session, authorized workload, policy check, финального owner/version scoped lookup и обязательной регистрации.

**Фактический local runtime.** `scripts/dev-up.sh` запускает три Go application processes на хосте и генерирует локальную demo PKI; `deploy/compose.yaml` поднимает только hardened PostgreSQL. Все demo listeners привязаны к loopback. Это намеренно ограниченный single-host test profile, а не готовая production/container topology. Текущие интерфейсы и порты перечислены в [API inventory](docs/architecture/API_INVENTORY.md).

**Фактическая структура репозитория:**

- `cmd/` — auth service, orders service, edge, DB migration и локальная PKI tooling.
- `internal/auth/`, `internal/orders/`, `internal/edge/`, `internal/platform/` — границы сервисов, PEP/PDP, transport и общие security primitives.
- `api/proto/`, `api/openapi/`, `gen/`, `sdk/pep/` — versioned contracts, generated types и интеграционный Go client.
- `deploy/compose.yaml`, `deploy/postgres/`, `deploy/pki/` — локальный PostgreSQL deployment, hardening и generated demo PKI.
- `scripts/`, `docs/`, `docs/adr/`, `docs/architecture/`, `docs/evidence/` — bootstrap/verification, implementation history, decisions, architecture и sanitized evidence.

Запрещены import orders business model в auth и общий repository, direct DB cross-access, hidden route bypass. Dependency boundary проверяется по go list и review. Runtime configs separate; локальный Compose ограничен PostgreSQL. Не менять родительский go.mod, соседние проекты и родительский Git.

## 2. Этапы, инструменты и блокирующие security gates

Каждый gate: objective, input source/version, artifacts, tests and actual status PASS/FAIL/BLOCKED/NOT RUN. При изменении security boundary повторить затронутые gates. Для текущих статусов использовать VERIFICATION, не исторические формулировки первоначального плана. Полный каталог T01–T22/X01–X16/M01–M24 в SECURITY_TESTING. ОУД 4 и ГОСТ 56939 — структура свидетельств, не декларация оценки.

### G0 — требования, применимость, evidence plan

- Выполнено 25.12.2026: [TRACEABILITY.md](TRACEABILITY.md) содержит применимость 757-П, CB01–CB19, LAW01–LAW17, AUTH-01–06 и MS-01–08; [THREAT_MODEL.md](THREAT_MODEL.md) фиксирует активы, границы, угрозы и инварианты. Независимая legal/ИБ проверка оставлена как условие реального production deployment.
- Матрица AUTH-01–06/MS-01–08 и CB01–19/LAW01–17 создана в TRACEABILITY.md. В п. 1.10.2 базовая функция аутентификации/авторизации относится к шагу; специальные требования ЕБС/ЕСИА/биометрии условны и не используются. Пункты 1.10.3–1.10.5 в части финансовых сообщений/операций находятся вне текущего read-only scope.
- TOE draft, trusted PEP assumption и operational environment перечислены в TRACEABILITY.md §6.1; production crypto/КИИ/ИСПДн условны. Не заявлять соответствие ОУД 4. Device/source data, retention и source IP ограничены synthetic web scope.
- Инструменты: реестр ЦБ, Росстандарт, БДУ, Markdown/CSV schema checker. Gate: каждый обязательный контроль и N/A имеет основание, тест или документальное доказательство, архитектура не расширяет финансовую функцию.

### G1 — защищённый bootstrap и воспроизводимость

- На начальном G1 (25.12.2026) создан отдельный Go module с временным placeholder path; после создания приватного GitHub repo 28.12.2026 module path установлен в `github.com/sirdont0/order-confirmation-authorization`. Go 1.27.5 установлен в user cache и закреплён official SHA-256; wrapper принудительно использует этот toolchain и локальный go.mod, `GOTOOLCHAIN=local`. Родительский go.mod не менялся.
- Выполнено: exact versions/module sums и direct license metadata восьми CLI tools зафиксированы в `tools.lock.yaml`; инструменты установлены в игнорируемый `.tools/bin`, global PATH/Go не менялись. `golangci-lint` GPL-3.0-only остаётся только локальным dev tool, не включать в продуктовый runtime/image. Транзитивные tool licenses требуют отдельной проверки перед распространением бинарников.
- На начальном G1 scaffold не имел runtime dependencies и `go.sum`; в G3–G7 добавлены PostgreSQL, gRPC/Protobuf и security/runtime modules, текущие версии закреплены в `go.mod`/`go.sum`. Toolchain и developer tools остаются отдельными от runtime.
- После G3–G7 добавлены PostgreSQL image/Compose, миграции, runtime DB roles, mTLS и runnable services. Контейнерное hardening, DB TLS, E2E и SDK workload проверены локально; фактические результаты и ограничения приведены в `docs/VERIFICATION.md`.
- `make tools`, `make tools-check`, `make check`, `make tools-smoke` прошли локально; migration/runtime DB roles реализованы. GitHub Actions CI добавлен после первоначального G1; см. `.github/workflows/ci.yml`. Глобальные установки не выполнялись.
- Gate G1: PASS для локального toolchain/bootstrap и минимального buildinfo scaffold; точные результаты в G1_BASELINE.md. Выбор edge, SCS adapter и session-store design перенесён в G2 после фиксации API/revoke contract. Не вводить собственный криптопримитив.

### G2 — architecture, trust model, API design

- DFD: browser, edge, auth public/internal listener, PEP, DB, audit, CA, operator/build chain. STRIDE+OWASP+58412/БДУ. Threats: BOLA, confused deputy, spoofed service/user, stale decision, revocation race, trust bundle, audit partition, resource exhaustion, supply chain, backup rollback. Inventory all routes, RPC, metadata, config, sockets and storage.
- ADRs: opaque vs OAuth/JWT; explicit Go policy vs Casbin/OpenFGA/SpiceDB; trusted owner facts vs replicated relationship store; Postgres primary; mTLS/service scopes; audit fail closed; revocation linearization. Security target draft + integration guide.
- Define OpenAPI v1 and proto Check, enum UNKNOWN invalid, request limits, response binding, status mapping, version compatibility and SDK behavior. Buf lint/build/breaking; schema review; no plaintext fallback.
- Gate: documented trust source for each identity/fact; tests for all critical risks; independent design review (if unavailable BLOCKED), no ambiguity in ownership or error semantics. No business mutation endpoint.

### G3 — authoritative data and policy

- Auth domain types, caller registry, immutable versioned policy, deny default, allow iff active verified session/user + permitted namespace/action + owner equality. No public admin API. Orders typed metadata and scoped projection with resource version; only own repository. Separate DB migration constraints and runtime roles.
- Unit/property exhaustive A/B/anonymous/unknown/caller scope matrix; repository version mismatch; mutation tests X01 on isolated copy for both PDP and PEP. Use Go test/race, gosec/staticcheck, DB integration via Testcontainers.
- Gate: T01–T07/T21, M05/M08–M09; no path to DTO except scoped selection, business state unchanged, mutation detected.

### G4 — credentials, sessions and primary store

- Argon2id benchmark on documented host, independent salts, constant-time compare, dummy hash for unknown account, bounded size/time/concurrency and login rate limits. Strict JSON parser and no raw logs. Synthetic fixture secrets documented, never production secrets.
- Opaque crypto/rand token, SHA-256 digest storage, DB expiry and revoked state; atomic login rotation/logout with audit commit. No session refresh in Check, absolute TTL 30m. SCS only if source review proves contract; otherwise explicit small domain repository with reviewed standard primitives.
- Real PostgreSQL transactions, migration/restart tests, two auth process replicas; deterministic barriers for stale writer, login/logout race. Primary consistency after confirmed revoke; backup restore invalidates old sessions before traffic.
- Gate: T08–T12/T18/T20, X02–X05, M07/M11–12/M13/M21/M24. No resurrected token, no fake logout success, bounded password resource cost; DB failure safe.

### G5 — transport and workload identity

- Private gRPC server и отдельный backend HTTPS ingress для аутентифицированного edge, demo PKI generation, explicit client/server SAN/EKU, RequireAndVerifyClientCert, root pool, no insecure bypass. Caller from TLS context + per-RPC allowlist, namespace/action scope. Separate public/health/internal listeners and egress. Cert rotation, disable caller with existing connection; no shared private keys.
- Use grpc-go, net/http, crypto/tls/x509, standard CA tooling, testssl.sh, grpcurl, Go TLS integration tests. No production trust materials. Inspect Compose network and published ports, non-root images/read-only filesystem where feasible.
- Gate: M03–M06/M18–M19, X07: wrong CA/SAN/EKU/expired/missing cert denied, legitimate workload with wrong scope denied, no plaintext fallback. TLS test results not certification.

### G6 — SDK, PEP and real interservice E2E

- SDK generated typed gRPC client, transport/config validation, deadlines, default deny on any error or unknown response, correlation, no cached allow, no automatic unsafe retries. PDP Check validates token and facts and returns bounded response. PEP reads metadata, validates binding, performs final scoped lookup, no DTO on failures.
- Public auth HTTPS and orders HTTPS via same-origin demo edge; routes from SPEC, strict cookies Secure/HttpOnly/SameSite, CSRF, no-store, bounded input/headers/timeouts and graceful shutdown. No user-controlled identity forwarded. No unsupported public route/reflection. Separate minimal second PEP in integration test to prove reusability.
- Tools: Buf, httptest, real process harness, curl/grpcurl, testcontainers. Gate: T01–T08/T13–14/T18–20, M01–02/M06–10/M19–20. E2E via actual TLS and DB mandatory; no mocks accepted as proof of integration.

### G7 — audit, monitoring, failure boundaries

- PDP decision record transaction before ALLOW; PEP independent audit before DTO. Strict schema, actor/caller identity, device/source provenance, stage, outcome, correlation, policy version. Sink permission, durable commit/partial write semantics, no raw data. Include anonymous failures and degraded dependencies, no invented actor. Distinguish decision from enforcement/delivery.
- Metrics and local traces: no raw credentials/PII, bounded labels, deadline, saturation, audit/DB errors, cert expiry, version; restricted operational listener. Define runbook and safe recovery.
- Go injected sink, real DB failure, log schema/secret canaries, concurrent JSON validation, Gitleaks. Gate T15–T17, X09–12, M15–17/M24; two correlated events, audit failure prevents protected response, no leaked values.

### G8 — robustness and security functional review

- Go race suite and deterministic concurrent tests; fuzz strict JSON, cookie, proto request, route, decision parsing, sanitized reproducer. Property tests and route inventory. SAST gosec/staticcheck plus optional project rules Semgrep; independent read-only review of source/dataflow, session and trust logic. Verify authz branch coverage (target 85% statements for security-critical packages, every negative branch mandatory; not regulatory metric).
- Verify checks themselves: X01 mutation in disposable copy; invalid response fixture triggers SDK fail-closed; negative tests assert body/headers/audit/state. No disabling scanner rules globally.
- Gate: T01–21/X01–12 и доступные к этому этапу M01–20 PASS (T22 и финальные M13–18 также повторяются на G9/G10); no unresolved high/critical issue; independent reviewer findings and retest recorded.

### G9 — DAST, TLS, нагрузка и chaos

- Disposable local stack only; ZAP baseline then controlled active API scan of own OpenAPI routes, Schemathesis optional, testssl.sh plus explicit mTLS tests. Separate authenticated A/B flows and revoked session fixtures. Scope local addresses/network, no external callbacks, real credentials or unrelated scans. Scan findings triaged, not merely count.
- k6 HTTP end-to-end + ghz gRPC Check benchmark separately; smoke, steady, ramp, soak, capacity and recovery. Zero unauthorized response throughout; proposed p95/p99 thresholds and resource bounds in SECURITY_TESTING, tune from measurements without silently relaxing security checks. Toxiproxy latency/disconnect, DB/audit shutdown and recovery; verify two replicas and fail closed.
- Gate: M13–18/M21–24, X13/X16; no leakage under stress, bounded degradation, documented baseline performance and actual recovery. Deep stress optional time profile only after required smoke, clearly status; do not call production DoS testing.

### G10 — dependency, artifact and configuration security

- Repeat go mod verify, govulncheck, gosec, staticcheck, Gitleaks, OSV optional, Trivy images/config, CycloneDX SBOM per binary/container, license and BDU advisory review. Pin versions/digests, no external scanner upload. Record SCA reachability and database date; verify no secrets in generated artifacts.
- Dependency change and policy version impact review; safe release provenance, source and binary metadata, no mismatched artifact. Any missing mandatory check BLOCKED. Gate M23, T22/X13: no open high/critical affecting product, all scanner outputs and triage present.

### G11 — delivery and acceptance

- One make run starts full local stack, prints demo endpoint without secrets; one make check runs mandatory suites, actual exit codes, test reports. make security-deep separately full extended profiles, make evidence sanitized artifacts. Clean setup from isolated project copy; both binaries separately buildable, SDK integration verified.
- Package manifest checksums, go version -m, module/SBOM, exact configs and source version; docs API/SDK, PKI and operator guide, risk limitations, incident drill. Check reproducibility; no claims of bit-identical build before measurement.
- Reviewer follows live demo: A own/B own, anonymous reject, A→B/B→A reject same as missing, revoke then old cookie reject, disable test workload, PDP outage no data, audit fields correlated, restore normal flow. Run make check. Final 1–2 page table 757-П → scenario → expected → test → actual. AI_USAGE factual roles, accepted/rejected suggestions and human verification.
- Gate: all mandatory tests PASS, evidence tied to release, independent review status explicit, remaining risks documented; no statement of formal certification. Deliverable exact original assignment plus integration evidence.

### G12 — production readiness and maintenance (outside coursework)

Legal applicability real entity/license/ИС/КИИ/ПДн and protected information flows; formal TOE/ОУД or certification, FSTEC/FSB crypto/operational evaluation, approved SКЗИ where required. Independent assessment of deployed ecosystem and PEP integrations, penetration testing under authorization, real RTO/RPO, HA DB/fencing, failover preserves revocation, secure SIEM/retention, cert lifecycle, incident reporting, patch and lifecycle/end-of-support. External IdP/tenant isolation/relationship engine only with new threat model and acceptance tests. No regulator can be declared passed based on local suite.

## 3. Testing and quality policy

Detailed tool selection and 62 groups (T01–22, X01–16, M01–24) in SECURITY_TESTING. The prior 38 groups are retained with changed semantics where necessary (notably persisted sessions on restart). Fail the gate for unauthorized allow, trust bypass, stale session after confirmed revoke, leaked protected data, absence of mandatory audit, unbounded resource usage, reachable serious CVE, stale/missing required report, incorrect contract compatibility or unresolved high severity. No scanner waiver without scoped rationale/owner/retest. All tools version-pinned; offline SCA not reported as passing.

Evidence per run:
```text
evidence/<run-id>/
  manifest.json
  traceability.md
  test-results.jsonl
  contracts/
  sast/
  sca/
  sbom/
  tls/
  dast/
  load/
  chaos/
  findings.md
  acceptance.md
  checksums.txt
```
Record exact commands without secrets, exit code, UTC, version/hash, test ID, environment, tool/DB versions, status and retest linkage. Reports sanitized. No raw session tokens, credential inputs, private PKI, protected data or unsanitized trace in evidence.

## 4. Dependency order and task ownership

G0→G1→G2 before production code. G3/G4/G5 can run in parallel only after shared interfaces fixed; disjoint file scopes (policy/orders, credentials/session/store, transport/PKI). G6 owns integration serially; G7 follows integration, G8/G9/G10 can overlap only on independent read-only artifacts/disposable stacks (no concurrent stress on same host). G11 final acceptance. No agent count target. Human verifies requirements, chosen threat model, accepted residual risks, actual output. Separate reviewer cannot certify compliance.

Current state (28.12.2026): G0–G2 design/toolchain baseline and G3–G7 implementation exist. Real DB, mTLS, SDK and application suites exercised; extended checks and their limitations recorded in [current verification matrix](docs/VERIFICATION.md). Independent review, remaining extended gates and production/regulatory assessment remain open. Preserve original assignment and historical snapshots.
