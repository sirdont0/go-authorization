# Фактическая верификация и остаточные риски

**Срез:** 28.12.2026 · **Окружение:** локальный синтетический стенд, macOS `darwin/arm64`, Docker/PostgreSQL.<br>
**Граница:** результаты подтверждают только перечисленные локальные проверки. Это не независимый аудит, не pentest, не регуляторное заключение и не production certification.

Краткая приёмка исходного задания — [ACCEPTANCE](ACCEPTANCE.md). Хронология G0–G12 — [IMPLEMENTATION_HISTORY](IMPLEMENTATION_HISTORY.md). Опубликованные обезличенные сводки — [индекс evidence](evidence/README.md). Raw logs, локальная PKI и credentials остаются исключёнными из Git.

## 1. Приёмка и инженерные проверки

| Проверка | Результат | Что именно подтверждено / ограничение |
|---|---|---|
| `make verify-local` | **PASS**, exit 0 на локальном стенде | Source pipeline, PostgreSQL integration, DB TLS, E2E/audit reconciliation и live SDK workload. Два полноценных HA auth replicas не проверялись. |
| `make check` | **PASS**, exit 0 | Pinned tools, Buf/OpenAPI contracts, gofmt, vet, unit/race, build, `go mod verify`, Staticcheck, golangci-lint, gosec (0 issues), govulncheck (known vulnerabilities не найдены в проверенном dependency graph), Gitleaks, Trivy FS, CycloneDX SBOM, negative tool fixtures и 7 audit-check tests. Родительская Git history не сканируется. |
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
| PEP audit sink | **PASS в локальном scope** | Partial/zero/invalid write и fsync failure переводят sink в unhealthy; неполная последняя строка отклоняется; `/healthz` деградирует. Package coverage 83.1%; WORM и multi-process locking отсутствуют. |

## 2. Нагрузка и деградация

Локальные ориентиры нагрузочного скрипта: p95 ≤150 ms, p99 ≤400 ms, unexpected response rate <1%, ноль успешных cross-owner DTO. Это экспериментальные пороги, не SLA и не нормативные требования. Профиль в основном состоит из синтетических GET через Edge → PEP → gRPC PDP → PostgreSQL; login/Argon2 находится вне timed phase.

### Timing ramp: 50–300 RPS

| Target | Actual RPS | p95 / p99, ms | Unexpected errors | Итог |
|---:|---:|---:|---:|---|
| 50 | 50.01 | 14.41 / 16.44 | 0% | **PASS** |
| 100 | 100.00 | 11.15 / 13.00 | 0% | **PASS** |
| 150 | 149.99 | 13.45 / 257.48 | 0.0556% | **PASS по локальным порогам** |
| 200 | 199.97 | 57.99 / 74.20 | 0% | **PASS в этом прогоне** |
| 300 | 212.36 | 1294.61 / 1328.43 | 28.01% | **FAIL** — целевая скорость не достигнута, хвостовая latency и ошибки неприемлемы |

### Повторные post-CRL прогоны на 200 RPS

| Run | Actual RPS | p95 / p99, ms | Completed / scheduled | Unexpected errors | Итог |
|---|---:|---:|---:|---:|---|
| v2 | 199.99 | 12.23 / 18.26 | 12000 / 12000 | 0% | **PASS** |
| v3 | 193.54 | 1137.75 / 1499.96 | 11744 / 12000 | 2.13% | **FAIL** |
| v4 | 189.91 | 1076.88 / 1099.62 | 11547 / 12000 | 3.78% | **FAIL** |
| v5 | 199.97 | 18.65 / 38.78 | 12000 / 12000 | 0% | **PASS** |
| v6 | 187.73 | 1491.13 / 1803.21 | 11410 / 12000 | 4.92% | **FAIL** |
| v7 | 199.99 | 21.25 / 38.14 | 12000 / 12000 | 0% | **PASS** |

**Вывод:** нельзя заявлять устойчивую capacity 200 RPS: успешные и неуспешные повторы чередуются. 300 RPS не выдержан. Успешные v2/v5/v7 не отменяют провальные v3/v4/v6.

### 30-минутный soak на 100 RPS

Фактически 99.97 RPS за 1800 s; 179945 из 180000 запросов завершены; p95/p99 17.58/41.73 ms. По локальному порогу error rate 0.0478%, поэтому формальный результат тестового скрипта — PASS. Но прогон **не был безошибочным**: 55 запросов dropped, 31 unexpected response, включая 25 HTTP 503. Для этих 25 `pdp_unavailable` событий найден committed PDP row; audit reconciliation показала 179920 correlated events, 25 unavailable-with-committed-decision и 0 orphan/unexplained rows. Причина краткого burst и оставшихся 6 unexpected responses не установлена.

### Диагностика 200 RPS

В v7 PostgreSQL sampling собрал 60 snapshots: 13 WAL sync wait samples, 1 WAL write wait sample, 0 lock wait samples. Средний CPU по наблюдению: auth 9.97%, orders 6.62%, edge 4.47%. `track_io_timing` и `track_wal_io_timing` были выключены, поэтому длительность WAL waits не измерена. Редкие CRL stack samples и отдельный быстрый `FileSink.Sync()` microbenchmark не доказывают root cause. **Причина секундных latency spikes не установлена.**

`fsync=on`, `synchronous_commit=on` и PDP timeout 300 ms не ослаблялись. Не отключать durable audit или PostgreSQL durability ради прохождения нагрузочного теста. Следующие измерения: low-overhead per-stage timing для edge proxy, PEP append/sync, gRPC client/server, pgx acquire, SQL/commit/WAL и mixed login/load.

Подробная обезличенная сводка: [performance-summary.json](evidence/performance-summary.json).

## 3. DAST, TLS и supply chain

### OWASP ZAP

Локальный synthetic scan: 7 импортированных URL; passive API baseline и ограниченный active profile с allowlist из 5 правил. Оба запуска завершились с exit 0, FAIL/WARN findings не было; присутствовали 3 informational alert types (client error response, authentication request identified, non-storable content), active profile зарегистрировал 12 client-error occurrences. Это **не полный authenticated DAST** и не выполнение всех правил сканера. Raw request evidence не публикуется.

### testssl.sh

После hardening на локальном edge: 43 INFO, 39 OK, 2 WARN и 1 HIGH. HIGH `cert_revocation` остаётся **OPEN**: у server certificate edge нет CRL/OCSP URI. Для inbound workload mTLS есть отдельная fail-closed signed CRL проверка и отзыв на уже открытых HTTP/gRPC соединениях, но она не решает server-certificate revocation для browser/SDK, public CRL/OCSP endpoint, multi-instance distribution, persistent anti-rollback после restart или hot trust rotation. Не добавлять фиктивный revocation URI. TLS/production PKI release gate открыт.

Другие scanner warnings: отсутствие GOST engine в локальном OpenSSL (не проверка СКЗИ) и NPN, неприменимый к TLS 1.3-only endpoint. TLS session ticket lifetime после hardening не рекламируется.

### Toolchain и PostgreSQL image

Pinned tools: Staticcheck 0.8.2, golangci-lint 2.16.0, gosec 2.31.0, govulncheck 1.11.0, Gitleaks 8.30.1, Buf 1.76.0, Trivy 0.77.0, CycloneDX GoMod 1.12.0. Проверены module sums, negative fixtures и локальный SBOM. Trivy scan выбранного PostgreSQL 18.7 hardened image не нашёл HIGH/CRITICAL vulnerabilities на момент сканирования. Это snapshot, который нужно повторять при обновлении образа.

**Открыто:** независимый review лицензий транзитивных зависимостей и БДУ, production SBOM per release, signed provenance/attestation и проверка воспроизводимости релизного артефакта.

## 4. Статус G0–G12

| Gate | Текущий статус | Остаток |
|---|---|---|
| G0 | Документальный baseline выполнен | Независимая legal/ИБ-проверка не проводилась |
| G1 | **PASS** | Полный транзитивный license review не выполнен |
| G2 | Контракты/архитектура реализованы, contract checks **PASS** | Независимое architecture review открыто |
| G3–G7 | Основные компоненты и local core scenarios **PASS** | Business repository synthetic/in-memory; device identity, WORM/retention, managed PKI и HA не доказаны |
| G8 | **PARTIAL** | Independent review, полная branch/coverage matrix и все T/X/M не закрыты; несколько security-critical packages ниже 85% coverage target |
| G9 | **PARTIAL** | 200 RPS нестабилен; 300 RPS FAIL; root cause, mixed login/load и gRPC/resource profiling открыты; TLS HIGH открыт |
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
