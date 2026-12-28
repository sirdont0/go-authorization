# Secure SDLC и отдельная программа испытаний микросервиса

26.12.2026. План испытаний сохраняется как acceptance contract; актуальные результаты — в [VERIFICATION](docs/VERIFICATION.md). Цель: контролируемый тестовый контур с синтетическими данными и проверяемыми критериями, а не обещание отсутствия уязвимостей. Только собственный disposable стенд, loopback/private Docker network, отдельная тестовая CA, без production endpoints, реальных credentials, публичного сканирования или внешней отправки результатов.

## 1. Инструменты во время разработки (prevent/detect before merge)

| Инструмент | Назначение | Gate и проверяемый результат |
|---|---|---|
| Go fmt, vet, [Staticcheck](https://staticcheck.dev/) | Формат, типовые дефекты и статические проверки | G1–G11, zero untriaged findings. |
| [gosec](https://github.com/securego/gosec) | Go SAST: опасные конструкции, crypto, ошибки | G3–G11, SARIF/JSON, triage каждого предупреждения, regression. |
| [Semgrep](https://semgrep.dev/docs/) Community Engine (optional) | Дополнительные локальные правила: отсутствие auth interceptor, raw credential logging, insecure TLS config | G2/G8/G10; сначала проверить поддержку конкретных Go patterns, positive/negative rules fixtures; не считать полным dataflow audit. |
| [govulncheck](https://go.dev/doc/security/vuln/) + Go mod verify | Reachability известных Go vulns, целостность скачанных modules | G1/G10, database freshness, advisory и reachability triage, не просто число CVE. |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Дополнительная SCA для multi-language/tools lockfiles | G10, отдельно от go reachability. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Секреты в исходниках/артефактах | G1–G11; только scoped project, redacted reports, не родительский Git history. |
| [Buf](https://buf.build/docs/) | Proto lint, generate, breaking changes | G2/G6/G11, versioned schema and compatibility. |
| [CycloneDX GoMod](https://github.com/CycloneDX/cyclonedx-gomod) | Go SBOM отдельно для auth и orders | G10/G11, licenses, versions and artifact linkage. |
| [Trivy](https://github.com/aquasecurity/trivy) | Container/config/OS SCA, SBOM | G1/G10/G11, pinned images, no untriaged high findings. |
| [Cosign](https://github.com/sigstore/cosign) (optional) | Provenance/signature verification | G11; локальный demo artifact, не юридическая ЭП/СКЗИ. |

Безопасная среда: pinned Go patch, tools manifest с источником/hash/license, go.sum и checksum DB, runtime/minimal DB permissions, обязательное review security-sensitive changes, CI с минимальными правами и зафиксированными action SHA, no external upload, secret store, не запускать непроверенные install scripts. Настроить локальный pipeline прежде кода, не полагаться на AI как независимого оценщика. Привязка: ГОСТ 56939 §5.6 (архитектура), §5.7 (модель угроз), §5.8 (кодирование), §5.10 (SAST), §5.15–5.17 (секреты/композиция/поставщики), §5.20 (приёмка), §5.23 (уязвимости). См. REGULATORY.

## 2. Инструменты тестирования работающего стенда (detect after build)

| Инструмент | Что проверяем | Ограничение |
|---|---|---|
| Go testing, httptest, race, [fuzz](https://go.dev/doc/security/fuzz/) | Реальные handlers, property tests, parsers, lifecycle, concurrency, errors, audit | Race detector не доказывает отсутствие логических race; обязательны детерминированные barriers. |
| [Testcontainers Go](https://golang.testcontainers.org/modules/postgres/) | Реальный PostgreSQL и повторяемые миграции, изоляция тестовых данных | Проверять реальные процессы отдельно; не мокать TLS/DB в acceptance. |
| [grpcurl](https://github.com/fullstorydev/grpcurl) | Ручные positive/negative contract checks с локальными proto и test client cert | Не заменяет suite; reflection не нужен. |
| [OWASP ZAP Baseline](https://www.zaproxy.org/docs/docker/baseline-scan/) и [API Scan](https://www.zaproxy.org/docs/docker/api-scan/) | Passive web analysis и отдельный active API profile по OpenAPI на disposable instance | Не видит все BOLA, не тестирует полноценно internal gRPC; ограничить target и destructive paths, synthetic sessions. |
| [Schemathesis](https://github.com/schemathesis/schemathesis) (candidate) | Generative OpenAPI validation, malformed inputs, stateful contracts | Подтвердить версию/CLI на G1; отдельные клиентские fixtures, schema не доказывает ownership. |
| [testssl.sh](https://github.com/testssl/testssl.sh) | TLS versions, cipher configuration, certificate chain | Не подтверждает service identity authorization; проверять mTLS отдельно своим Go suite. |
| [k6](https://grafana.com/docs/k6/latest/using-k6/thresholds/) | HTTP mixed traffic, thresholds, resource exhaustion/recovery | Test traffic only; ожидаемые 401/404/429 не считать transport failure; любое чужое 200 — failure независимо от latency. |
| [ghz](https://github.com/bojand/ghz) | gRPC Check throughput/latency с test mTLS и synthetic sessions | Не заменяет end-to-end HTTP+audit нагрузку. |
| [Toxiproxy](https://github.com/Shopify/toxiproxy) | Network delay, connection reset, partition, recovery в тестовом окружении | Не заменяет DB durability/failover test, управлять только disposable proxies. |
| Docker Compose + controlled test hooks | Stop/restart auth, orders, DB; audit write failure; resource constraints | Не уничтожать реальные данные; failure injection через test adapters и dedicated fixture. |

Основной набор: Go suites + real Postgres + ZAP + testssl + k6 + ghz + Toxiproxy. Schemathesis и Semgrep — дополнительные кандидаты, если дают полезное покрытие. G1 versions и CLI закреплены в [tools.lock.yaml](tools.lock.yaml); positive/negative tool fixtures запускаются `make tools-smoke`. Версии и license caveats прямых инструментов описаны в [G1_BASELINE.md](G1_BASELINE.md). Не запускать одновременно несколько стресс-тестов: измерять по одному профилю на фиксированном окружении.

## 3. Контрактные и adversarial проверки

Исходные 22 группы T01–T22 и 16 групп X01–X16 сохраняются как идентификаторы; их полные определения в [baseline research](docs/baseline-v1/RESEARCH.md) и [baseline plan](docs/baseline-v1/IMPLEMENTATION_PLAN.md). Актуализация: T10 абсолютный TTL (idle optional); X05 вместо обязательной инвалидации при restart — DB-backed sessions сохраняются до expiry/revoke, memory smoke mode отдельно инвалидирует; T15–17/X09–12 проверяют два независимых audit sinks; X07 проверяет оба TLS hops; T01–T06/X06 выполняются через edge и реальные PEP/PDP. X01 mutation только в изолированной копии, восстановление и retest. Остальное сохраняется по смыслу, не требует монолитной архитектуры.

| ID | Проверка на собственном стенде | Критерий |
|---|---|---|
| M01 | E2E два независимых процесса + edge + real DB, A/B/no session | Полная матрица 200/401/404, ни одного чужого DTO. |
| M02 | SDK подключает второй тестовый PEP | Независимый namespace, нет зависимости auth от бизнес-схемы. |
| M03 | Отсутствующий/чужой CA client certificate, неправильный EKU | TLS/RPC отказ, не создано allow; проверить также backend ingress без доверенной edge identity. |
| M04 | Неверный server SAN / CA / срок | PEP fail-closed, без plaintext downgrade. |
| M05 | Валидная cert другой workload | Scope/namespace/action deny; mTLS не равно permission; edge certificate не даёт прав Check. |
| M06 | Клиентские user_id/owner/caller headers и недоверенный forwarding | Не влияют на verified subject/caller/facts. |
| M07 | Отсутствующий, неизвестный, дублирующийся или невалидный token | Отказ, bounded processing. |
| M08 | Decision binding: чужой action/id/version, missing/unknown enum | PEP не выдаёт DTO даже при malformed fake PDP response. |
| M09 | Изменение owner/version между decision и lookup | Scoped lookup отказывает; нет выдачи stale data. |
| M10 | Replay старого решения через тестовый adapter | Нельзя использовать решение вне текущего RPC и ресурса. |
| M11 | Logout в replica A, новый Check в replica B | После подтверждённого commit старый token не разрешается. |
| M12 | Конкурентный login/logout/Check с barriers | Нет resurrection; уже начатый Check учитывается по контракту. |
| M13 | DB outage/timeout/failed migration | Safe 503, ни одного protected response, readiness degraded. |
| M14 | PDP недоступен/timeout/network partition | Bounded deadline, no cached allow, восстановление. |
| M15 | PDP audit transaction failure | Нет успешного ALLOW без записи. |
| M16 | PEP audit sink failure после PDP ALLOW | Нет protected DTO; PDP/PEP outcomes различимы. |
| M17 | Совпадение correlation/decision_id при успехе и отказе | Две корректные записи при штатном доступе, verified actor, source provenance; при отказе компонента фиксировать доступные события без выдуманного результата второго sink; no raw secrets. |
| M18 | Ротация leaf/CA и disable caller, включая существующее соединение | Допустимая смена не ломает trust; запрещённый caller получает deny. |
| M19 | Private listener, admin/health/reflection/debug, DB roles | Нет внешнего обходного пути и общих DB credentials. |
| M20 | Buf compatibility и SDK failure cases | Несовместимое изменение блокируется, неизвестный response fail-closed. |
| M21 | Bounded request/message/body, rate/bulkhead, saturation | Неограниченных очередей нет, корректные 429/503, recovery. |
| M22 | Load/soak mix across A/B/anonymous/revoked | Zero unauthorized success/secret leakage, performance thresholds. |
| M23 | TLS/runtime/config/secret/SBOM/SAST/DAST evidence | Закрыты блокирующие findings, все инструменты реально исполнены. |
| M24 | Restart/backup restore/incident drill | Revocation semantics сохранена, recovery документирован; нет production notification. |

Отрицательные тесты оценивают не только status, но body/headers, изменения состояния, audit, side effects. Мутационный тест: в отдельной временной копии ослабить owner predicate, убедиться, что тесты падают; удалить только эту копию, не оставлять изменённый код. Для policy и PEP checks отдельно проверить, что fixtures действительно вызывают нужный отказ. Fuzz targets: strict JSON parser, cookie parsing, proto request validation, route ID, decision validation; bounded duration, сохранять sanitized corpus и reproducer. Проверки недействительного сертификата и поддельных контекстов выполняются только с заранее созданными синтетическими тестовыми сертификатами.

## 4. План нагрузки и отказов

Метрики: end-to-end p50/p95/p99, gRPC latency, throughput, unexpected 5xx/transport errors, expected deny/429, CPU/RSS, goroutines, DB pool/wait, audit throughput/disk, recovery time. Не использовать реальные пароли/токены в отчётах. Предварительные тестовые цели (не НПА, уточнить после benchmark и согласовать):
- smoke 10 RPS 1 мин, warm-up; steady 100 RPS 5 мин на документированном локальном железе, 90% own/foreign/missing GET, 10% login/logout с ограниченным числом hashing workers. Если login saturates, отдельно измерить capacity и тестировать пропорционально; не скрывать это.
- p95 HTTP <= 150 ms, p99 <= 400 ms для GET на steady; p95 Check <= 75 ms; unexpected error rate < 1% в штатном тесте. Отдельно login latency и hashing budget, цели после измерения. 0 unauthorized protected responses и 0 raw secrets независимо от нагрузки.
- ramp 25→50→100→200 RPS с короткими ступенями и контролем RAM/CPU/диска; прекратить при OOM risk, неконтролируемой очереди, чужом 200 или выходе за бюджет стенда. Stress beyond capacity ожидаемо даёт 429/503, но не allow. Soak 30 мин при стабильной измеренной нагрузке, затем cooldown/recovery.
- network/DB failure: injected latency, disconnect, stop/restart dependency, audit write failure; измерять bounded timeout, отсутствие unauthorized allow и время восстановления. Цель восстановления после снятия fault — 30 s локально, предварительная. Настоящие RTO/RPO и SLA определяются процессами НФО/779-П.
- auth workload test отдельно: bounded login rate, concurrent Argon2 memory measured, revocation during load, two replicas. Для DB restore не допускать возврата старых сессий; baseline безопасного restore — invalidate sessions перед выдачей трафика, задокументировать outage.

## 5. Безопасный запуск и критерии

Целевые targets приёмки (реализованные команды и незакрытые этапы см. README и VERIFICATION):
- make run: одноразовый demo stack, local edge, private internal network.
- make check: format, unit/race, contract, real DB integration, E2E, mTLS/authz/negative, bounded fuzz, SAST/SCA/secrets/SBOM/container config, короткий DAST/load/chaos smoke. Все required tools missing -> nonzero/BLOCKED, а не PASS.
- make security-deep: длительный fuzz, active API profile на disposable stand, TLS scan, full load/soak/chaos, independent review.
- make evidence: sanitized manifest с source/version hashes, tool versions, timestamps, exit status, severity triage, artifact and test IDs, reports.

Блокирующие findings: любой cross-owner/cross-namespace access, unknown identity принят, revoked token принят после commit, authorization bypass, sensitive data leak, TLS trust failure допускает request, audit failure даёт protected response, устаревшие/невыполненные обязательные проверки, uncontrolled resource exhaustion, существенная известная достижимая уязвимость. Остаточные риски документируются; сканеры и автотесты не заменяют внешнюю оценку и пентест с надлежащим разрешением. Нельзя гарантировать абсолютную безопасность.


## Conditional future test — 7219-У п. 1.11¹

`FUT-01` не входит в текущий обязательный suite: текущий demo не принимает электронные сообщения к исполнению через Интернет. Если scope будет расширен, добавить тесты на transport-level session start/end, client device network+transport address (IP+port), service network+transport address (IP+port), trusted proxy provenance, correlation with actor/message, incomplete event and spoofed forwarding headers. Одновременно потребуется пересмотреть p. 1.10.3/1.10.4 controls (double control, structural/logical validation, duplicate detection, channel protection, signature/authorized-message creation).
