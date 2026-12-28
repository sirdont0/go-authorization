# Фактическая верификация и остаточные риски

28.12.2026. Только локальный синтетический стенд проекта 1. Не независимая оценка, не регуляторное заключение и не аттестация production. PASS относится к указанному тесту/версии/объёму, а не ко всем возможным угрозам. Краткая таблица исходного задания — [ACCEPTANCE](ACCEPTANCE.md).

## 1. Приёмка и инженерные испытания

| Проверка | Статус и фактическое свидетельство |
|---|---|
| `make verify-local` | PASS, exit 0 при повторном запуске 28.12.2026 после исправления G124, CRL alternate-chain hardening, PEP audit fail-closed hardening и PDP policy-snapshot correction. Source pipeline, Go unit/race, реальный PostgreSQL (existing и clean isolated DB), DB TLS, E2E, строгая сверка свежего E2E и второй SDK workload. Включает runtime column ACL/session lifecycle regression; свежий E2E audit — 10/10 correlated, 0 orphan. |
| `make check` | PASS, включая pinned tools, Buf/contract, fmt, vet, unit/race, build, module verify, Staticcheck, golangci-lint, gosec (0 issues), govulncheck (no vulnerabilities found в текущей БД), Gitleaks (no leaks found), Trivy source/config/secret, SBOM, negative tool fixtures и 7 audit-check tests. Не сканирует родительский Git history. |
| `make test-e2e` | PASS: A→A/B→B 200, anonymous/malformed/revoked 401, A→B/B→A 404, одинаковый чужой/отсутствующий response, минимальный DTO, method 405, duplicate JSON 400, wrong origin 403, cookie attributes, spoofed identity rejected, CA-valid wrong workload rejected, no raw test credentials in logs. |
| `make test-sdk-live` | PASS: второй scoped namespace, disable workload, отдельный client cert, отрицательные server SAN/CA и client CA/EKU/missing certificate. Не переносить demo identity в другие системы. |
| `make test-integration` | PASS, повторено 28.12.2026 на существующей и чистой отдельной БД: независимые PDP owner/namespace/tenant/resource checks; runtime column-level grants, запрет чтения/изменения закрытых колонок, запрет TEMP, TTL ≤30 min, запрет будущего `created_at`, immutable revocation, primary DB session lifetime/revocation между пулами, повторный `Migrate()` и конкурентная ротация. Два независимо запущенных auth replicas как полный HA профиль не испытаны. |
| `make test-db-tls` | PASS: verify-full, чужая CA и неверный hostname отклонены. Demo DB на loopback может использовать explicit plaintext override; production запрещает его. |
| `make test-authorization-mutations` | PASS: исходные suites проходят, обе отдельные мутации owner check обнаружены (PDP и PEP); disposable source/DB. evidence/authorization-mutations.json. |
| `make test-backup-restore` | PASS, повторено 28.12.2026: две disposable logical DB, 3 s; воспроизведён rollback hazard, инвалидирована 1 сессия; старый token после восстановления запрещён, новый работает, старый остаётся запрещённым. evidence/backup-restore.json. Не полный DR. |
| `make test-resilience` | PASS, повторено 28.12.2026: suspended PDP/DB → 503 без DTO; readiness 503; recovery PDP 0 s, DB 0 s, DB restart 1 s; revoked остаётся 401, active — 200 после restart. |
| Edge gateway boundary | PASS: public origin is validated as an HTTPS origin-only value; Host/Origin comparison normalizes DNS case and default port; duplicate Origin values are rejected; spoofed proxy identity, client-IP, client-certificate and proxy-authorization headers are stripped. Rebuilt edge live smoke with mTLS backends: wrong/duplicate Origin → 403, normalized same-origin forwarded, spoofed Host → 400. `FuzzCanonicalHTTPSOrigin`: 486715 executions/10 s. Package-local race coverage: 95.7%. |
| Login cancellation / Argon2 bulkhead | PASS: уже отменённый request context не занимает свободный Argon2 slot и не создаёт session; отмена, обнаруженная после проверки пароля, также останавливает создание session. Regression: `TestCanceledLoginDoesNotConsumeHashSlot`. |
| `make fuzz` | PASS, 6 targets по 10 s, 4 workers. Strict JSON 30278, opaque token 3498114, cookie 551135, route 767459, decision binding 20288, protobuf CheckRequest 135969 executions (reported counters). .local/fuzz-crl-final.log. Длительный corpus campaign и полный coverage gate не закрыты. |
| PKI/identity/CRL regression | PASS: TestLocalPKITrustReplacement; TestVerifiedPeerURILifetime; signed direct-issuer client CRL validation/reload/expiry/rollback; отзыв клиента на уже открытых HTTP/gRPC соединениях; отказ на critical/unsupported CRL extensions; alternate `VerifiedChains` regression — любой действующий issuer CRL с revoked serial блокирует leaf независимо от порядка альтернативных цепочек. Отдельный CLI drill подтвердил `-revoke-cert` и `-refresh-crl`: CRLNumber 2→3→4, serial отозванного leaf сохранился после refresh. Не hot trust rotation, server-certificate revocation или multi-instance CRL distribution. |
| PEP audit sink | PASS: partial write, zero/invalid write count и fsync error переводят sink в unhealthy; последующие записи блокируются; неполная последняя строка отклоняется при старте; `/healthz` возвращает 503 при известной неисправности sink. Package coverage 83.1%; tamper-evident/WORM и multi-process file locking остаются production gates. |
| PostgreSQL runtime ACL / PDP snapshot | PASS: `003_runtime_least_privilege` применена в локальной БД; runtime не имеет table-level SELECT/INSERT/UPDATE/DELETE на `users`, `sessions`, `policy_state`, `auth_audit`, `decision_audit`; только необходимые column grants сохранены. `TEMP=false`, CONNECT=true, trigger `sessions_lifecycle_guard` enabled, прямой EXECUTE trigger function запрещён. Runtime не может обновлять `sessions.expires_at`, но может обновить только `revoked_at`. Policy version, workload enabled flag и permission scope читаются одним statement/snapshot; existing и clean DB lifecycle tests PASS. |
| PostgreSQL image | PASS для выбранного authz-postgres:18.7-hardened: Trivy HIGH/CRITICAL — 0 на дату скана; `make test-postgres-hardening` на fresh disposable cluster подтвердил UID 70, effective caps 0, no-new-privileges, read-only rootfs, network none, две роли без privileged flags и ноль role memberships. evidence/postgres-hardening.json и evidence/postgres-*; повторять при обновлениях. |

## 2. Нагрузка, деградация, корреляция

Профиль — синтетические GET, равномерная смесь 6 классов (own A/B, cross A/B, anonymous, revoked). Login для подготовки сессий вне timed phase. Пороги локального теста: p95 ≤ 150 ms, p99 ≤ 400 ms, unexpected errors < 1%, ни одного чужого успешного DTO. Не SLA и не смешанный login/load benchmark.

| Прогон | RPS | p95 / p99, ms | Ошибки | Результат |
|---|---:|---:|---:|---|
| load-steady.json, до TLS hardening | 100, 300 s, 30000/30000 | 15.45 / 28.41 | 0% | PASS |
| load-final-100.json, до hardening | 100, 60 s, 6000/6000 | 13.31 / 29.84 | 0% | PASS |
| load-final-200.json, до hardening | 199.98, 60 s, 12000/12000 | 39.88 / 72.84 | 0% | PASS |
| load-pki-100.json, после hardening | 100, 60 s, 6000/6000 | 14.17 / 20.00 | 0% | PASS |
| load-pki-200-contended.json | 178.32, 60.36 s, 10764/12000 | 596.60 / 647.50 | 13.9167% | FAIL |
| load-pki-200.json, повтор старого генератора | 199.89, 60 s, 11994/12000 | 129.39 / 253.30 | 0.05% (6 drops) | PASS по исходным порогам |
| load-crl-100-v2.json, post-CRL | 100, 60 s, 6000/6000 | 11.51 / 13.44 | 0% | PASS; 100 workers, service p95 9.40 ms |
| load-crl-150-v1.json, post-CRL | 149.99, 60 s, 9000/9000 | 12.67 / 20.79 | 0% | PASS; 150 workers, service p95 11.18 ms |
| load-crl-200-v2.json, post-CRL | 199.99, 60 s, 12000/12000 | 12.23 / 18.26 | 0% | PASS; 200 workers, client queue p95 1.23 ms, service p95 11.35 ms |
| load-crl-200-v3.json, повтор на актуальном процессе | 193.54, 60.68 s, 11744/12000 | 1137.75 / 1499.96 | 2.13% (256 dropped) | FAIL: no unexpected HTTP responses, but service latency/capacity unstable |
| load-crl-200-v4.json | 189.91, 60.8 s, 11547/12000 | 1076.88 / 1099.62 | 3.775% (453 dropped) | FAIL: service p50 1031.94 ms; client queue p95 only 2.36 ms |
| load-crl-200-v5.json, controlled retest with PostgreSQL sampling | 199.97, 60.01 s, 12000/12000 | 18.65 / 38.78 | 0% | PASS; service p95 18.07 ms, client queue p95 1.27 ms |
| load-crl-200-v6.json, app samples + PostgreSQL sampling | 187.73, 60.78 s, 11410/12000 | 1491.13 / 1803.21 | 4.9167% (590 dropped) | FAIL: service p50 825.17 ms; client queue p95 2.20 ms |
| load-crl-200-v7.json, edge sample + 1 s PostgreSQL sampling | 199.99, 60 s, 12000/12000 | 21.25 / 38.14 | 0% | PASS; service p95 20.07 ms, client queue p95 1.21 ms |
| load-crl-100-soak-30m.json, post-CRL | 99.97, 1800 s, 179945/180000 | 17.58 / 41.73 | 0.0478% (31 unexpected responses, 55 dropped) | PASS по локальным порогам; 25 HTTP 503 |

Post-CRL 100 и 150 RPS прошли с нулём drops/errors. 200 RPS не принят как повторяемая capacity: v2/v5/v7 прошли, v3/v4/v6 завершились FAIL. В v4 service p50 составил 1031.94 ms при client queue p95 2.36 ms; в v6 — 825.17 ms при client queue p95 2.20 ms. При этом audit корреляция полная для каждого завершённого запроса: v4 11547/11547, v5 12000/12000, v6 11410/11410, v7 12000/12000; drops не создают PEP events. Успешный v7 прошёл с 199.99 RPS и p95/p99 21.25/38.14 ms. Во всех этих прогонах PDP timeout 300 ms и security thresholds не ослаблялись.

Причина нестабильности не установлена. CRL `ClientRevocation.Check`/mutex не выглядит доказанным bottleneck: в 60-секундных macOS samples v4/v6 эти stack entries редки, но sample counts не являются измерением wall time. PEP `FileSink` действительно делает `Sync()` под mutex на каждое событие; отдельный 1000-write microbenchmark в том же host filesystem дал p50/p95/p99 0.024/0.044/0.084 ms (max 0.706 ms), что не объясняет секундные хвосты. PostgreSQL 18.7 оставлен с `fsync=on`, `synchronous_commit=on`, `wal_sync_method=fdatasync`; в v5/v6/v7 sampled `WalSync` встречался соответственно в 5/35, 17/35 и 13/60 snapshots, но успешный v7 тоже содержал такие snapshots. Неназначенных lock waits не наблюдалось. `pg_test_fsync` на том же Docker volume показал 52 µs/op для `open_datasync`, 69 µs для `fdatasync`, 108 µs для `fsync`; `track_io_timing` и `track_wal_io_timing` пока выключены, поэтому длительность WAL wait не измерена. Эти данные — корреляции, не root-cause доказательство; не отключать fsync/synchronous commit и не ослаблять PEP audit durability ради latency. См. `evidence/performance-diagnostics-200-rps.json` и `.local/pgstat-crl-200-v{5,6,7}.log`.

Login и Argon2 выполняются до timed phase; нагрузка теста — только GET через Edge → Orders PEP → gRPC PDP → PostgreSQL и PEP audit sink, поэтому связывать этот latency spike с Argon2 оснований нет. Следующий шаг — low-overhead per-stage timing без частого suspend-based sampling: Edge proxy, PEP audit append/sync, gRPC client/server, pgx pool acquire, SQL и commit/WAL sync; затем повторить 200 RPS под контролем host CPU/VM. `scripts/load-local.py` отдельно измеряет client queue и service latency. Sustained capacity 200 RPS не заявляется. Production capacity, resource attribution, mixed login/load, отдельный gRPC benchmark и root-cause анализ остаются OPEN.

30-минутный soak на 100 RPS завершился штатно (`SOAK_EXIT=0`, `AUDIT_EXIT=0`): 179945/180000 запросов завершены, actual 99.97 RPS, client queue p95 2.65 ms, service p95/p99 15.55/39.76 ms. 55 запросов были dropped; 31 получили `unexpected_response`, из них 25 — HTTP 503. Все 25 PEP `pdp_unavailable` событий пришлись на короткий burst около 04:06:36; для каждого найден committed PDP row, 0 unavailable без committed decision, 0 orphan/unexplained rows. В приложенческих логах ERROR/WARN не найдено. Причина burst и оставшихся 6 unexpected responses по агрегированному evidence не установлена; поэтому soak считается PASS только по заданным локальным порогам, а не безошибочным прогоном. См. `evidence/load-crl-100-soak-30m.json` и `evidence/audit-crl-100-soak-30m.json`.

| Audit evidence | Результат |
|---|---|
| evidence/audit-final-runtime.json | До hardening: 18010/18010 PEP событий с соответствующими PDP rows; 6002 allow, 6004 denied, 6004 unauthenticated, 0 unmatched. |
| evidence/audit-pki-contended.json | После hardening, E2E + оба load профиля до остановки: 16774 PEP events, 16340 correlated with returned decision; 434 unavailable, 11 из них с committed PDP; 0 unexplained/orphan rows. |
| evidence/audit-pki-runtime.json | Повторный 200 RPS: 11994/11994, по 3998 allow/denied/unauthenticated, 0 unmatched. |
| evidence/audit-crl-runtime-v2.json | Post-CRL успешные 100+200 RPS: 18000/18000 correlated, 6000 allow/6000 denied/6000 unauthenticated, 0 unmatched. |
| evidence/audit-crl-150-v1.json | Post-CRL 150 RPS: 9000/9000 correlated, 3000 allow/3000 denied/3000 unauthenticated, 0 unmatched. |
| evidence/audit-crl-runtime-v3.json | Нестабильный повтор: 11744/11744 завершённых запросов correlated, 3910 allow/3916 denied/3918 unauthenticated, 0 unavailable и 0 unmatched; 256 drops не получили PEP event. |
| evidence/audit-crl-200-v4.json | Нестабильный повтор: 11547/11547 correlated, 3851 allow/3858 denied/3838 unauthenticated, 0 unavailable и 0 unmatched; 453 drops не получили PEP event. |
| evidence/audit-crl-200-v5.json | Контрольный 200 RPS retest: 12000/12000 correlated, 4000 allow/4000 denied/4000 unauthenticated, 0 unavailable и 0 unmatched. |
| evidence/audit-crl-200-v6.json | Нестабильный 200 RPS повтор: 11410/11410 завершённых запросов correlated, 3803 allow/3789 denied/3818 unauthenticated, 0 unavailable и 0 unmatched; 590 drops не получили PEP event. |
| evidence/audit-crl-200-v7.json | Успешный 200 RPS повтор: 12000/12000 correlated, 4000 allow/4000 denied/4000 unauthenticated, 0 unavailable и 0 unmatched. |
| evidence/performance-diagnostics-200-rps.json | Сводка v3–v7, PostgreSQL wait snapshots, sampled stack entries и fsync microbenchmarks; root cause не установлен. |
| evidence/audit-crl-100-soak-30m.json | 30 min / 100 RPS: 179945 PEP events и 179945 PDP rows; 179920 correlated, 25 unavailable с committed PDP, 0 unavailable без committed PDP, 0 orphan/unexplained. |
| evidence/assignment-audit.json | Повторная локальная приёмка: 10/10, 2 allow, 4 denied, 4 unauthenticated, 0 unmatched. |
| .local/audit-final-history.log | Исторические 30668 PEP events, 30678 PDP rows; 16 legacy fixture-shaped direct PDP rows, 0 unexplained. Не выдавать за полное 1:1 исторической базы. |

## 3. Внешние сканеры и triage

OWASP ZAP pinned image 2.17.1, post-CRL scan: 7 импортированных URL; passive API baseline и ограниченный active profile с явным allowlist из 5 правил (`40003`, `40008`, `40012`, `40018`, `6`); оба процесса exit 0, 0 FAIL/WARN. В каждом JSON три informational alerts: client error response, authentication request identified, non-storable content; active scan зарегистрировал 12 client-error response occurrences. Это не полный authenticated DAST и не все 120 active rules: `PASS: 120` — aggregate scanner/script summary, а не доказательство выполнения всех правил. Отчёты .local/zap-crl-final/{baseline.json,active.json}; не публиковать raw request evidence.

testssl.sh pinned image, local edge only, с явным локальным CA, post-CRL повтор: 43 INFO, 39 OK, 2 WARN, 0 LOW/MEDIUM/CRITICAL, 1 HIGH. TLS 1.3 only; legacy SSL/TLS и перечисленные scanner protocol vulnerabilities не обнаружены. .local/tls-crl-final/tls.json.

| Finding | Статус |
|---|---|
| LOW TLS_session_ticket: lifetime 604800s | FIXED: отключены tickets/resumption в Go server/client configs. Повторный testssl сообщает INFO: no lifetime advertised. |
| WARN engine_problem | Ограничение scanner OpenSSL: нет GOST engine. Не доказывает проверку СКЗИ, не снимает требование промышленного crypto profile. |
| WARN NPN | NPN недоступен для TLS 1.3-only host; устаревшие протоколы не включать ради scanner warning. |
| HIGH cert_revocation | PARTIALLY MITIGATED / OPEN: scanner всё ещё видит отсутствие CRL/OCSP URI у server certificate edge; не добавлять фиктивный URI. Для inbound workload mTLS реализован отдельный fail-closed механизм operator-supplied signed full direct-issuer CRL: проверка на handshake и каждом HTTP/gRPC request, refresh до 1 s на активном ingress, проверка serial и rollback в процессе. Regression подтверждает отзыв на уже открытых HTTP/gRPC соединениях. Это не обеспечивает отзыв server cert у SDK/edge/browser clients, публичный OCSP/CRL endpoint, persistent anti-rollback после restart, multi-instance distribution или hot trust rotation. TLS release gate и production PKI остаются OPEN. |

## 4. Coverage snapshot

`./scripts/go.sh test -count=1 -coverprofile=/tmp/authz-coverage.out -cover ./...` выполнен с disposable PostgreSQL DB, на которой test runner применил все три миграции. Это package-local statement coverage (вызовы импортированных пакетов из чужих test binaries не прибавляются к их package-local проценту); профиль оставлен только во временном `/tmp`, ниже сохранён агрегированный результат:

| Package | Statements |
|---|---:|
| `internal/auth/password` | 69.2% |
| `internal/auth/service` | 65.8% (после добавления cancellation guards; package-local `-cover` повторён отдельно) |
| `internal/auth/store/postgres` | 72.7% |
| `internal/auth/transport/grpcapi` | 93.2% |
| `internal/auth/transport/httpapi` | 94.3% (direct handler tests: workload identity, routing/readiness, strict JSON, login/logout, cookies) |
| `internal/edge` | 95.7% |
| `internal/orders/audit` | 83.1% |
| `internal/orders/pep` | 90.8% |
| `internal/platform/dbconfig` | 92.0% |
| `internal/platform/httpx` | 67.2% |
| `internal/platform/identity` | 92.9% |
| `internal/platform/ratelimit` | 82.8% |
| `internal/platform/secureid` | 71.4% |
| `internal/platform/tlsutil` | 88.4% (direct TLS profile, CRL parser/validation and alternate-chain revocation tests) |
| `sdk/pep` | 68.3% |

Внутренний ориентир плана — ≥85% statements для security-critical packages — теперь достигнут для `httpapi`, `grpcapi`, `dbconfig`, `identity`, `tlsutil`, Edge и PEP. `audit` пока на 83.1%; auth service, Postgres store и SDK также ниже ориентира. Процент не заменяет обязательные negative tests, mutation checks и трассировку T/X/M.

## 5. Gates и границы доказательства

| Gate | Статус |
|---|---|
| G0–G1 | Документальный и локальный bootstrap PASS. Правовая применимость и внешняя оценка OPEN. |
| G2 | Architecture/contract baseline есть, contract suite PASS; independent architecture review OPEN. |
| G3–G7 | Основная реализация и перечисленные local core scenarios PASS. Mutable business repository, полная эксплуатационная telemetry/retention, managed PKI и настоящий HA остаются за пределами доказанного. |
| G8 | PARTIAL: unit/race, fuzz, mutations PASS; package-local ≥85% target достигнут для `httpapi`, `grpcapi`, `dbconfig`, `identity`, `tlsutil`, Edge и PEP; audit 83.1%, auth service, Postgres store и SDK ниже ориентира. Независимое review, полная branch/coverage matrix и все T/X/M не закрыты. |
| Authentication abuse throttling | PARTIAL: per-source in-memory limiter (default 10 attempts/minute per process) and bounded per-process Argon2 concurrency exist. Per-account controls and shared/distributed rate limiting across replicas are not implemented; account-lockout/DoS trade-offs require an explicit design before production. |
| G9 | PARTIAL: local load, ZAP scoped, resilience и 30 min × 100 RPS soak PASS по локальным порогам; в soak были 25 transient `pdp_unavailable` и 55 drops, причина burst не установлена. 200 RPS имеет успешные и неуспешные повторы, sustained capacity/root cause не доказаны; TLS HIGH открыт, gRPC/resource profiling не закрыты. |
| G10 | PARTIAL: source checks, hardened PostgreSQL scan и local SBOM прошли; производственный SBOM/provenance, independent dependency/license/БДУ review и release gate не закрыты. |
| G11 | Локальная функциональная приёмка исходного задания PASS (`make verify-local`). Формальный release gate OPEN: independent review, clean-machine reproduction, полный evidence matrix, TLS HIGH. |
| G12 | NOT RUN / внешняя граница: реальный оператор/правовой режим, ЦБ/ФСТЭК/ФСБ, ОУД/СКЗИ по применимости, MFA/IdP, SIEM/WORM, HA/DR и внешняя оценка. |

Код и результаты находятся в локальном проекте, который пока не имеет собственного Git commit: вышестоящий Git root видит весь каталог как untracked. Не утверждать signed release provenance или attested commit. `make evidence` связывает локальные исходники, rebuilt binaries и отчёты SHA-256, не автоматически атрибутируя исторические runtime reports к новому build. Локальные логи/PKI/credentials исключены из передачи; агрегаты в evidence, manifest и SBOM можно проверить отдельно. Не выполнять проверки против третьих сторон.
