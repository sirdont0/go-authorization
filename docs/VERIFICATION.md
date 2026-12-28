# Фактическая верификация и остаточные риски

**Срез:** 28.12.2026 · **Окружение:** локальный синтетический стенд, macOS `darwin/arm64`, Docker/PostgreSQL.<br>
**Граница:** результаты подтверждают только перечисленные локальные проверки. Это не независимый аудит, не pentest, не регуляторное заключение и не production certification.

Краткая приёмка исходного задания — [ACCEPTANCE](ACCEPTANCE.md). Хронология G0–G12 — [IMPLEMENTATION_HISTORY](IMPLEMENTATION_HISTORY.md). Опубликованные обезличенные сводки — [индекс evidence](evidence/README.md). Raw logs, локальная PKI и credentials остаются исключёнными из Git.

## 1. Приёмка и инженерные проверки

| Проверка | Результат | Что именно подтверждено / ограничение |
|---|---|---|
| `make verify-local` | **PASS**, exit 0 на локальном стенде | Source pipeline, PostgreSQL integration, DB TLS, E2E/audit reconciliation и live SDK workload. Два полноценных HA auth replicas не проверялись. |
| `make check` | **PASS**, exit 0 | Pinned tools, Buf/OpenAPI contracts, gofmt, vet, unit/race, build, `go mod verify`, Staticcheck, golangci-lint, gosec (0 issues), govulncheck (known vulnerabilities не найдены в проверенном dependency graph), Gitleaks, Trivy FS, CycloneDX SBOM, negative tool fixtures и 7 audit-check tests. Родительская Git history не сканируется. |
| `go test -cover ./...` | **PASS** | Statement coverage snapshot: audit 87.2%, PEP 90.9%, timing 88.2%, HTTP API 94.3%, gRPC API 93.5%, Edge 95.8%; несколько security-critical packages остаются ниже внутренней цели 85%. PostgreSQL integration tests в standalone-запуске пропускаются без test DB env; integration suite отдельно прошла. Полная branch matrix не закрыта. |
| `make test-e2e` | **PASS** | Owner A→A/B→B: 200; anonymous/malformed/revoked: 401; cross-owner A→B/B→A: 404; foreign/missing response одинаков; minimal DTO; unsupported method 405; duplicate JSON 400; wrong Origin 403; spoofed identity и unauthorized workload отвергнуты. |
| Свежая audit reconciliation | **PASS: 10/10** | 10 PEP events сопоставлены с 10 PDP rows; 2 allow, 4 denied, 4 unauthenticated; 0 orphan/unexplained rows. См. [sanitized assignment summary](verification-submission.json). |
| `make test-integration` | **PASS** | Existing и clean isolated DB; owner/namespace/tenant/resource checks; runtime column ACL; запрет TEMP; session TTL/revocation; immutable revoke semantics; concurrent rotation; repeated migration. |
| `make test-db-tls` | **PASS** | `verify-full`; чужая CA и неверный hostname отклонены. Local demo допускает явный loopback plaintext override; production запрещает его. |
| `make test-sdk-live` | **PASS** | Второй scoped namespace и отдельный client cert; wrong server SAN/CA, client CA/EKU и missing client cert отвергнуты. Demo identity нельзя переносить в другие системы. |
| `make test-authorization-mutations` | **PASS** | В disposable source copy и отдельной synthetic DB обнаружены обе мутации owner check — в PDP и PEP. См. [summary](evidence/authorization-mutations.json). |
| `make test-backup-restore` | **PASS** | Две disposable logical DB; rollback hazard воспроизведён; одна сессия инвалидирована; старый token после restore запрещён, новый работает, старый остаётся запрещённым. Это не полный DR. См. [summary](evidence/backup-restore.json). |
| `make test-resilience` | **PASS** | При suspend PDP/DB — 503 без DTO; readiness деградирует; после восстановления доступ возвращается; revoked token остаётся 401, active — 200 после DB restart. Recovery в тесте составил 0–1 s. |
| `make test-postgres-hardening` | **PASS** | Fresh cluster: UID 70, effective capabilities 0, `no-new-privileges`, read-only rootfs, network `none`, две непривилегированные роли, 0 role memberships. См. [summary](evidence/postgres-hardening.json). |
| `make fuzz` | **PASS, bounded** | 6 targets по 10 s / 4 workers: strict JSON, opaque token, cookie, route, decision binding, Protobuf CheckRequest. Длительная corpus campaign и полный coverage gate не закрыты. |
| Edge boundary / origin fuzz | **PASS в указанном scope** | Canonical HTTPS origin, duplicate Origin rejection, Host normalization, strip spoofed proxy identity/client-IP/cert headers; live smoke и fuzz выполнены. Не заменяет внешний gateway assessment. |
| PEP audit sink | **PASS в локальном scope** | Bounded queue/group commit; каждый `Write` подтверждается только после fsync batch. Partial/zero/invalid write, fsync failure, queue saturation и graceful drain проверены; shutdown flush сохраняет предел batch size. Audit package — 87.2% statement coverage. WORM и multi-process locking отсутствуют. |

## 2. Нагрузка и деградация

Локальные ориентиры нагрузочного скрипта: p95 ≤150 ms, p99 ≤400 ms, unexpected response rate <1%, ноль успешных cross-owner DTO. Это экспериментальные пороги, не SLA и не нормативные требования. Профиль в основном состоит из синтетических GET через Edge → PEP → gRPC PDP → PostgreSQL; login/Argon2 находится вне timed phase.

### Исторический timing ramp до group commit: 50–300 RPS

| Target | Actual RPS | p95 / p99, ms | Unexpected errors | Итог |
|---:|---:|---:|---:|---|
| 50 | 50.01 | 14.41 / 16.44 | 0% | **PASS** |
| 100 | 100.00 | 11.15 / 13.00 | 0% | **PASS** |
| 150 | 149.99 | 13.45 / 257.48 | 0.0556% | **PASS по локальным порогам** |
| 200 | 199.97 | 57.99 / 74.20 | 0% | **PASS в этом прогоне** |
| 300 | 212.36 | 1294.61 / 1328.43 | 28.01% | **FAIL** — целевая скорость не достигнута, хвостовая latency и ошибки неприемлемы |

### Исторические повторные post-CRL прогоны на 200 RPS (до group commit)

| Run | Actual RPS | p95 / p99, ms | Completed / scheduled | Unexpected errors | Итог |
|---|---:|---:|---:|---:|---|
| v2 | 199.99 | 12.23 / 18.26 | 12000 / 12000 | 0% | **PASS** |
| v3 | 193.54 | 1137.75 / 1499.96 | 11744 / 12000 | 2.13% | **FAIL** |
| v4 | 189.91 | 1076.88 / 1099.62 | 11547 / 12000 | 3.78% | **FAIL** |
| v5 | 199.97 | 18.65 / 38.78 | 12000 / 12000 | 0% | **PASS** |
| v6 | 187.73 | 1491.13 / 1803.21 | 11410 / 12000 | 4.92% | **FAIL** |
| v7 | 199.99 | 21.25 / 38.14 | 12000 / 12000 | 0% | **PASS** |

**Исторический вывод:** до изменения PEP audit writer повторные результаты были нестабильными: v2/v5/v7 проходили, v3/v4/v6 проваливались; отдельный 300 RPS прогон не достиг цели. Эти результаты сохранены как baseline, а не скрыты.

### Повторная проверка после bounded synchronous group commit

Новый writer использует отдельный поток, bounded queue (512 ожидающих записей), batch до 64 событий и окно сбора 1 ms. Успех каждого `Write` возвращается только после `fsync` batch, содержащего это событие. После admission отмена HTTP context не прерывает ожидание durable result; до admission context cancellation освобождает слот. При saturation применяется bounded backpressure; write/fsync error poison-ит sink и отклоняет текущие и ожидающие запросы. Graceful close перестаёт принимать новые записи и синхронно дренирует уже принятые.

| Profile | Completed / scheduled | Actual RPS | p50 / p95 / p99, ms | Unexpected errors | Login | Result |
|---|---:|---:|---:|---:|---|---|
| Pure 200 RPS × 60 s | 12000 / 12000 | 199.98 | 12.92 / 17.72 / 19.40 | 0% | — | **PASS** |
| Mixed 200 RPS × 60 s | 12000 / 12000 | 199.98 | 13.18 / 17.72 / 19.51 | 0% | 6/6, p95 127.48 ms | **PASS** |
| Pure 300 RPS × 60 s | 18000 / 18000 | 299.97 | 11.99 / 17.11 / 19.64 | 0% | — | **PASS** |

Stage timing для PEP audit:

| Profile | Audit events | Queue wait mean / p95 upper, ms | fsync batches | Events / fsync | fsync mean, ms |
|---|---:|---:|---:|---:|---:|
| Pure 200 | 12000 | 1.618 / ≤10 | 9193 | 1.305 | 4.803 |
| Mixed 200 | 12000 | 1.600 / ≤10 | 9153 | 1.311 | 4.839 |
| Pure 300 | 18000 | 1.737 / ≤10 | 9377 | 1.920 | 4.946 |

Строгая audit reconciliation для mixed 200 + pure 300: **30000/30000** PEP events сопоставлены с committed PDP rows; 10000 allow, 10000 denied, 10000 unauthenticated, 0 unavailable, 0 orphan/unmatched. См. [обезличенную сводку](evidence/audit-group-commit.json) и [performance summary](evidence/performance-summary.json).

После 30-минутного soak полный local-history audit check завершился PASS: **629897 PEP events**, **629055 correlated**, 842 unavailable (55 с committed PDP decision, 787 без committed PDP decision); 16 unmatched PDP rows распознаны как старые direct-store/grpcurl fixtures (15 + 1), **0 unexplained PDP rows**. Это legacy-aware full-history сверка, а не отдельный fresh-only baseline для soak. См. [post-soak audit correlation](evidence/audit-correlation-post-soak-20261228.json).

### 30-минутный soak на 100 RPS

**Исторический прогон до group commit:** 179945/180000 запросов, 55 dropped и 31 unexpected response, включая 25 HTTP 503. Для 25 `pdp_unavailable` событий был найден committed PDP row; причина оставшихся 6 ответов не установлена. Это сохранённый baseline, а не результат текущей версии writer.

**Повтор после group commit, 28.12.2026:** 180000/180000 запросов за 1800.01 s, ровно 100 RPS; p50/p95/p99 — **12.14/16.07/18.62 ms**, service p50/p95/p99 — 10.16/12.92/15.29 ms, client queue p95 — 4.61 ms. `unexpected_error_rate` — 0.00222% (4/180000), формальный результат harness — **PASS**; dropped = 0, unauthorized success = 0, invalid protected response = 0. Фактические статусы: 59998 × 200, 59998 × 404, 60004 × 401.

Четыре дополнительных 401 пришлись на границу 30-минутного теста: тест использует статические session cookies, а абсолютный `SESSION_TTL` стенда равен 30 минутам. Harness пометил эти ответы как `unexpected_response`, поскольку не обновляет тестовые сессии; это согласуется с ожидаемым fail-closed expiry, а не с успешным доступом. Отдельный login load в этом прогоне был выключен (`login_load.configured_rps = 0`), поэтому его не считаем нагрузочно проверенным здесь.

Server timing deltas для этих 180000 запросов: edge request mean 9.80 ms, edge/backend round trip 9.70 ms, PDP handler 3.30 ms, PEP request 9.39 ms, PEP gRPC check 3.73 ms; audit queue wait 1.26 ms (p95 upper ≤2 ms), audit write 0.089 ms, audit fsync 4.17 ms (p95 upper ≤5 ms, p99 upper ≤10 ms); PostgreSQL commit mean 0.92 ms (p95 upper ≤2 ms, p99 upper ≤5 ms). `audit_write`/`audit_sync` считаются по batches: 179804 batches для 180000 PEP events. Полная локальная timing snapshot сохранена в ignored `evidence/`; обезличенная сводка: [post-group-commit soak JSON](evidence/post-group-commit-soak-100-rps-20261228.json).

### Диагностика до и после group commit

В instrumented baseline до group commit PEP `audit_lock_wait` составлял в среднем 658.975 ms (mixed) и 764.112 ms (pure), тогда как сам `fsync` занимал около 5 ms; gRPC, pgx acquire и SQL stages были на порядки быстрее. Это локализовало head-of-line queue в сериализованном PEP audit writer, который удерживал mutex во время `fsync`. После изменения очередь измеряется отдельно: mean 1.600–1.737 ms, p95 upper ≤10 ms; 12000–18000 событий проходят через 9153–9377 fsync batches. `audit_write`/`audit_sync` timing теперь считают batches, а `audit_queue_wait` — отдельные события.

Исторический PostgreSQL sampling v7 собрал 60 snapshots: 13 WAL sync wait samples, 1 WAL write wait sample, 0 lock wait samples. `track_io_timing` и `track_wal_io_timing` были выключены, поэтому длительность WAL waits в том прогоне не измерена. 30-минутный soak после group commit теперь выполнен; следующий шаг — crash/restart recovery на отдельном disposable audit file и повторяемость на Linux deployment profile.

`fsync=on`, `synchronous_commit=on` и PDP timeout 300 ms не ослаблялись. Результаты 100/200/300 RPS относятся только к synthetic single-host стенду: они не являются production SLA, HA/cross-host capacity или регуляторным доказательством. Следующие нагрузочные шаги — проверить restart/crash recovery на отдельном disposable audit file, повторяемость на Linux deployment profile и поведение на целевом production envelope.

Подробная обезличенная сводка: [performance-summary.json](evidence/performance-summary.json).

## 3. DAST, TLS и supply chain

### OWASP ZAP

Локальный synthetic scan: 7 импортированных URL; passive API baseline и ограниченный active profile с allowlist из 5 правил. Оба запуска завершились с exit 0, FAIL/WARN findings не было; присутствовали 3 informational alert types (client error response, authentication request identified, non-storable content), active profile зарегистрировал 12 client-error occurrences. Это **не полный authenticated DAST** и не выполнение всех правил сканера. Raw request evidence не публикуется.

### testssl.sh

После hardening на локальном edge: 43 INFO, 39 OK, 2 WARN и 1 HIGH. HIGH `cert_revocation` остаётся **OPEN**: у server certificate edge нет CRL/OCSP URI. Для inbound workload mTLS есть отдельная fail-closed signed CRL проверка и отзыв на уже открытых HTTP/gRPC соединениях, но она не решает server-certificate revocation для browser/SDK, public CRL/OCSP endpoint, multi-instance distribution, persistent anti-rollback после restart или hot trust rotation. Не добавлять фиктивный revocation URI. TLS/production PKI release gate открыт.

Другие scanner warnings: отсутствие GOST engine в локальном OpenSSL (не проверка СКЗИ) и NPN, неприменимый к TLS 1.3-only endpoint. TLS session ticket lifetime после hardening не рекламируется.

### Toolchain и PostgreSQL image

Pinned tools: Staticcheck 0.8.2, golangci-lint 2.16.0, gosec 2.31.0, govulncheck 1.11.0, Gitleaks 8.30.1, Buf 1.76.0, Trivy 0.77.0, CycloneDX GoMod 1.12.0. `make sbom` performs license detection (`-licenses -test`) and records it as CycloneDX evidence, not asserted legal conclusions. The current imported Go package graph has 12 external components with detected licenses (4 MIT, 6 BSD-3-Clause, 2 Apache-2.0); the resolved module graph has 51 entries, so this is not a complete review of every transitive module. See [dependency license detection](evidence/dependency-license-detection.md) and the [published CycloneDX SBOM](evidence/go.mod.cdx.json). Trivy scan выбранного PostgreSQL 18.7 hardened image не нашёл HIGH/CRITICAL vulnerabilities на момент сканирования. Это snapshot, который нужно повторять при обновлении образа.

**Открыто:** независимый review лицензий транзитивных зависимостей и БДУ, production SBOM per release, signed provenance/attestation и проверка воспроизводимости релизного артефакта.

## 4. Статус G0–G12

| Gate | Текущий статус | Остаток |
|---|---|---|
| G0 | Документальный baseline выполнен | Независимая legal/ИБ-проверка не проводилась |
| G1 | **PASS** | Полный транзитивный license review не выполнен |
| G2 | Контракты/архитектура реализованы, contract checks **PASS** | Независимое architecture review открыто |
| G3–G7 | Основные компоненты и local core scenarios **PASS** | Business repository synthetic/in-memory; device identity, WORM/retention, managed PKI и HA не доказаны |
| G8 | **PARTIAL** | Independent review, полная branch/coverage matrix и все T/X/M не закрыты; несколько security-critical packages ниже 85% coverage target |
| G9 | **PARTIAL** | Pure/mixed 200 RPS, pure 300 RPS и post-group-commit soak 100 RPS × 30 min прошли локальные пороги; четыре ответа 401 совпали с границей абсолютного TTL сессии; production/HA capacity не доказана, TLS HIGH открыт |
| G10 | **PARTIAL** | Independent license/БДУ review и signed provenance не выполнены |
| G11 | **PASS для исходного учебного задания** | Full release gate, clean-machine reproduction и external review открыты |
| G12 | **NOT RUN** | Внешняя production/legal/crypto/certification/HA/DR оценка не проводилась |

## 5. Как воспроизвести

~~~sh
make tools
make run
# в другом терминале
make verify-local
make test-backup-restore
make test-resilience
make test-authorization-mutations
make test-postgres-hardening
make fuzz
make docs-check
~~~

`make run` использует только синтетические credentials и локальную PKI. Raw logs, `.env.local`, generated private keys, local scanner request evidence и временные БД не добавляются в Git. Корневой каталог `evidence/` — локальный и игнорируется; в репозитории находятся только отобранные summaries в [`docs/evidence/`](evidence/README.md).

## 6. Безусловные production blockers

1. Определить реальный правовой статус оператора, виды деятельности, защищаемые сведения, ПДн/КИИ и применимость каждого НПА.
2. Закрыть server certificate revocation и утвердить production PKI/СКЗИ profile; Go TLS/mTLS не является доказательством сертифицированного СКЗИ.
3. Добавить device identity и утверждённые retention/WORM/SIEM controls для реального п. 1.11.
4. Доказать multi-instance consistency, HA/fencing, backup/restore RTO/RPO и распределённый rate limiting.
5. Завершить независимые legal/security/architecture reviews, разрешённый pentest, license/БДУ review и signed release provenance.
6. Провести новый load investigation; до этого не заявлять sustained capacity 200+ RPS.

До закрытия этих пунктов проект нельзя использовать как production auth provider или представлять как прошедший формальную оценку/сертификацию.
