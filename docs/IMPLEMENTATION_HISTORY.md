# История реализации: от задания до локальной приёмки

**Срез состояния:** 28.12.2026 · **Репозиторий:** `sirdont0/order-confirmation-authorization` · **Модуль Go:** `github.com/sirdont0/order-confirmation-authorization`.

Документ фиксирует не только план, но и фактически выполненные этапы, принятые решения, причины, проверки и оставшиеся ограничения. Статус `PASS` относится только к конкретному тесту и его локальному синтетическому окружению. Сводные команды и подробные измерения находятся в [VERIFICATION](VERIFICATION.md), нормативная граница — в [ACCEPTANCE](ACCEPTANCE.md).

**Точность хронологии.** G0–G12 — последовательность инженерных gates, а не восстановленный по минутам журнал коммитов. Отдельные даты этапов не проставляются там, где их нельзя подтвердить историей Git. Срез фактического состояния документации и тестов — 28.12.2026.

## Краткая карта этапов

| Этап | Цель | Фактический результат | Статус |
|---|---|---|---|
| G0 | Зафиксировать требования, применимость и угрозы | Scope задания, traceability, STRIDE/threat model и нормативные оговорки | Документально выполнен; внешняя legal/ИБ-проверка открыта |
| G1 | Воспроизводимый toolchain и безопасный bootstrap | Go 1.27.5, pinned security tools, Makefile, bootstrap и negative fixtures | **PASS** |
| G2 | Разделить границы доверия и закрепить API | DFD, STRIDE, ADR, OpenAPI/Protobuf v1, Buf compatibility checks | **PASS** по локальным контрактным проверкам; независимый review открыт |
| G3 | Построить авторитетное решение доступа | PDP, deny-by-default policy, caller scope, owner/tenant/resource checks | **PASS** в проверенных unit/integration/E2E сценариях |
| G4 | Безопасно хранить учётные данные и сессии | Argon2id, opaque sessions, PostgreSQL, rotation/revocation и TTL | **PASS** в локальных lifecycle/regression тестах |
| G5 | Защитить межсервисное взаимодействие | mTLS, workload identity, SAN/EKU, CRL validation и hardened DB TLS | **PARTIAL**: client workload revocation проверена; server certificate revocation/production PKI открыты |
| G6 | Встроить PEP и интеграционный SDK | Edge, Orders PEP, Go SDK, gRPC/mTLS, final scoped read | **PASS** для локального E2E; orders repository остаётся synthetic in-memory |
| G7 | Не выдавать данные без аудита и корректной деградации | Отдельный PDP/PEP audit, synchronous group commit/fsync/commit, bounded backpressure, fail-closed | **PARTIAL**: локальная регистрация работает; WORM/SIEM/device identity/retention не доказаны |
| G8 | Проверить код, гонки и негативные ветви | Unit/race, fuzz, mutation, SAST/SCA, coverage | **PARTIAL**: основные проверки прошли, coverage/review matrix не закрыты |
| G9 | Проверить нагрузку, DAST, TLS и восстановление | Load/soak, ZAP, testssl, resilience, durable PEP group commit | **PARTIAL**: 100 RPS × 30 min после group commit и 200/300 RPS local runs прошли пороги; TLS HIGH и production/HA gates открыты |
| G10 | Контролировать зависимости, контейнеры и артефакты | Pinned tools, Trivy, Gitleaks, govulncheck, SBOM, hardened PostgreSQL | **PARTIAL**: локальные проверки есть; transitive license/БДУ review и signed provenance открыты |
| G11 | Сдать исходное упражнение и воспроизводимый стенд | `make verify-local`, 3 исходных сценария, audit reconciliation | **PASS** для учебного задания; release gate не закрыт |
| G12 | Подготовить промышленную эксплуатацию | Реальный оператор, PKI/СКЗИ, HA/DR, SIEM/WORM, внешняя оценка | **NOT RUN**; вне учебного задания |

## Ключевые альтернативы и причины выбора

| Этап | Не выбранная альтернатива | Почему выбран текущий вариант |
|---|---|---|
| G0 | Расширить упражнение до полной системы НФО и заявить общее соответствие 757-П | Исходное задание ограничивает работу допуском к экрану чтения; идентификация, подписание, исполнение, внешние интеграции и сертификация прямо исключены. |
| G1 | Использовать глобальный Go и незакреплённые версии сканеров | Локальный pinned toolchain и `tools.lock.yaml` делают проверки повторяемыми и не меняют системную среду разработчика. |
| G2 | Монолит с общей бизнес-БД или отдельный внешний policy engine | Разделение PDP/PEP удерживает проверку рядом с владельцем данных; явной Go policy достаточно для узкого и стабильного набора правил, без дополнительной распределённой инфраструктуры. |
| G3 | Принимать subject/owner из HTTP headers или тела запроса; проверять владельца только в PDP | Subject выводится из серверной сессии, а PEP повторно проверяет owner/version непосредственно перед выдачей DTO. |
| G4 | JWT и локальный allow-cache | Opaque session с digest в PostgreSQL позволяет проверять актуальный revoke state и не полагаться на истечение самодостаточного токена. |
| G5 | Ограничиться TLS или считать сертификат достаточным разрешением | mTLS устанавливает workload identity, а namespace/action/resource scope проверяется отдельно. Отзыв server certificate остаётся открытым, это не скрывается. |
| G6 | Выполнять авторизацию только на публичном edge | PEP размещён в orders service рядом с бизнес-данными; edge не является единственной границей контроля. |
| G7 | Асинхронный best-effort audit после отправки ответа | PEP делает bounded group-commit append + `fsync` до release DTO; каждый запрос ждёт durable acknowledgement; при saturation/ошибке sink запрос закрывается fail-closed. |
| G8 | Ограничиться happy-path unit tests | Добавлены race, integration, negative, mutation, bounded fuzz и статические проверки; при этом неполная coverage/branch matrix честно оставлена PARTIAL. |
| G9 | Ослабить `fsync`, `synchronous_commit` или PDP timeout ради throughput | Bounded synchronous group commit убрал измеренную сериализацию PEP audit без best-effort ack; 100 RPS × 30 min и 200/300 RPS прошли локальные пороги. Production capacity, HA и TLS revocation остаются открытыми. |
| G10 | Использовать плавающие версии инструментов и публиковать только бинарный результат | Версии закреплены, формируется CycloneDX SBOM; независимая проверка лицензий/БДУ и signed provenance всё ещё требуются. |
| G11 | Считать локальную приёмку доказательством production readiness | PASS присваивается только исходным учебным сценариям и локальным тестам; чистая машина, внешний review и production release gates остаются открытыми. |
| G12 | Имитировать промышленную PKI/HA/DR без реального оператора и требований | G12 оставлен NOT RUN: такие решения требуют реальной модели угроз, правового scope, инфраструктуры и независимой оценки. |

Эта таблица кратко фиксирует главные trade-offs; детальные причины, интерфейсы и последствия приведены в [ADR](adr/) и разделах ниже.

## G0 — требования и нормативная граница

**Цель.** Не превратить короткое упражнение в недоказуемое заявление о соответствии всей НФО. Исходный дефект — выдача поручения только по идентификатору без проверки владельца.

**Зафиксированные ограничения.** Два заранее зарегистрированных синтетических клиента и два синтетических поручения; только чтение шага подтверждения. Реальная идентификация, биометрия, ЕСИА/ЕБС, подписание, получение подписанного финансового сообщения, подтверждение операции, исполнение, внешние интеграции и сертификация исключены.

**Решения.** Пункт 1.10 рассматривается на уровне выбранного технологического участка. Пункт 1.10.2 не исключён целиком: базовая функция аутентификации/авторизации относится к шагу; специальные меры для биометрии и ЕСИА не нужны, поскольку интеграций нет. Пункты 1.10.3–1.10.5 в части финансовых сообщений и операций находятся вне scope. Пункт 1.11 покрывается частично техническим аудитом; полный device identity и промышленная сохранность журналов не реализованы.

**Артефакты.** `SPEC.md`, `TRACEABILITY.md`, `REGULATORY.md`, `THREAT_MODEL.md`, `docs/SECURITY_TARGET.md`, [ACCEPTANCE](ACCEPTANCE.md). Будущая редакция 7219-У отделена от действующего на дату среза текста: основная часть вступает в силу 01.01.2027.

**Статус.** Документальный baseline подготовлен. Независимое юридическое и ИБ-заключение не проводилось и не заявляется.

## G1 — воспроизводимая разработка и toolchain

**Цель.** Сделать сборку и проверки повторяемыми, не менять глобальный Go и не полагаться на произвольные версии сканеров.

**Решения и реализация.** Go 1.27.5 закреплён в `scripts/bootstrap-go.sh` и `go.mod`; официальный архив проверяется по SHA-256 из официального Go download feed. Toolchain устанавливается в пользовательский cache, а восемь security/development tools и два protobuf codegen plugins — в локальный `.tools/bin`. Точные версии, Go module sums и direct license metadata зафиксированы в `tools.lock.yaml`. Для сборки инструментов используется отдельный `.tools/go-build-cache`; перед и после сборки крупного Trivy build cache очищается, чтобы не переполнять ephemeral CI runner и не затрагивать глобальный Go cache разработчика. `golangci-lint` используется только как локальный dev tool, не включается в runtime image. После создания приватного GitHub-репозитория placeholder module path заменён на фактический `github.com/sirdont0/order-confirmation-authorization`.

**Проверки.** `make bootstrap-go`, `make tools`, `make tools-check`, `make tools-smoke`, `make check`; отрицательные fixtures подтверждают, что инструменты находят контролируемые ошибки/секреты/уязвимые зависимости.

**Ограничения.** Проверены лицензии прямых модулей инструментов; полный аудит транзитивных лицензий не выполнен. Лицензия исходного кода проекта не выбрана.

## G2 — архитектура и контракты

**Цель.** Развести доверенные факты, policy decision и бизнес-данные; исключить обход PEP и не связывать auth-service с бизнес-схемой.

**Решения.** Auth service владеет сессиями, workload registry и PDP. Orders service владеет данными поручения и выполняет PEP. Взаимодействие — versioned Protobuf/gRPC поверх mTLS; внешний HTTP-контракт описан в OpenAPI. Для небольшого policy scope выбран явный Go policy вместо отдельного внешнего policy engine: меньше инфраструктуры и проще доказать конкретные owner/namespace/action проверки. Зафиксированы семь ADR, DFD, STRIDE и integration guide.

**Проверки.** `make contracts-check`, Buf lint/build/compatibility и OpenAPI semantic checks входят в `make check`.

**Ограничения.** Независимое архитектурное review не проводилось. Draft security target не является согласованной границей TOE.

## G3 — авторитетная политика и данные

**Цель.** Разрешать доступ только при совпадении проверенного субъекта, разрешённого workload, namespace/action и владельца ресурса.

**Решения и реализация.** Deny-by-default. Subject берётся из server-side session, а не из пользовательских headers/body. PDP проверяет активную сессию и scope вызывающего сервиса; PEP повторно проверяет владельца и версию при финальном чтении. Ответ PDP привязан к текущему запросу/ресурсу/версии. Неизвестные enum/неполные/чужие решения отклоняются.

**Проверки.** Unit, PostgreSQL integration, E2E A→A/B→B, A→B/B→A, spoofed identity headers, decision binding и mutation tests для PDP и PEP.

**Ограничения.** Бизнес-репозиторий поручений — синтетический in-memory repository. Его жизненный цикл и конкурентные изменения в отдельной production business DB не доказаны.

## G4 — credentials, sessions и PostgreSQL

**Цель.** Обеспечить контролируемую стоимость проверки пароля, отзыв сессии и отсутствие resurrection после гонок/восстановления БД.

**Решения и реализация.** Argon2id с ограничением параллелизма и login rate limiter. Случайный opaque token выдаётся клиенту, в PostgreSQL хранится digest. TTL абсолютный, 30 минут; logout/rotation меняют серверное состояние. JWT и локальный cache allow не выбраны, потому что для упражнения важна проверка актуального revoke state.

**Проверки.** Password/auth tests, strict JSON tests, session TTL, revocation, concurrent rotation across independent pools, PostgreSQL migrations/ACL, запрет TEMP, column-level grants, backup/restore rollback drill.

**Ограничения.** Rate limiter и Argon2 bulkhead локальны процессу; нет per-account и распределённого rate limiting между replicas. Два полноценных HA auth replicas не испытаны.

## G5 — транспорт и workload identity

**Цель.** Отличать доверенный сервис от клиента, имеющего только сетевую доступность, и не допускать plaintext fallback.

**Решения и реализация.** HTTPS на edge и backend, gRPC/mTLS между PEP/PDP, проверка CA, SAN, EKU и точного workload URI SAN; scope проверяется отдельно от TLS identity. Для клиентских workload сертификатов добавлен signed direct-issuer CRL с fail-closed проверкой на handshake и запросах, включая уже открытые HTTP/gRPC соединения.

**Проверки.** PostgreSQL TLS valid/untrusted CA/wrong hostname; SDK wrong server SAN/CA, wrong client CA/EKU и missing client cert; CRL reload/expiry/rollback/revocation tests.

**Открыто.** В testssl остаётся HIGH `cert_revocation`: у edge server certificate нет CRL/OCSP URI. Client workload CRL не решает отзыв server certificate для browser/SDK, multi-instance CRL distribution, persistent anti-rollback после restart или production PKI. TLS release gate не закрыт.

## G6 — PEP, SDK и интеграционный поток

**Цель.** Сделать проверку реальным межпроцессным потоком, а не только набором моков.

**Решения и реализация.** Typed Go SDK имеет deadlines и fail-closed поведение. Edge принимает публичный HTTPS и направляет same-origin запросы к auth/orders. Orders PEP проверяет доверенный edge peer, обращается к PDP по gRPC/mTLS, проверяет binding, делает финальный owner/version scoped read и только после успешной записи audit возвращает DTO.

**Проверки.** Live SDK workload, E2E на реальных локальных процессах и PostgreSQL, негативные сертификаты, duplicate JSON keys, Origin/Host/forwarding headers, cookie flags и методы вне GET.

**Ограничения.** Это demo integration profile, не production service mesh, не полноценный multi-tenant IAM и не реальная бизнес-БД.

## G7 — аудит и fail-closed границы

**Цель.** Сохранить различие между PDP decision и PEP enforcement и не выдавать защищённые данные, если обязательная регистрация не удалась.

**Решения и реализация.** PDP audit записывается в транзакции БД до возврата ALLOW. PEP пишет отдельный JSONL event через bounded queue и group commit: несколько событий могут объединяться в один append + `fsync`, но каждый вызов `Write` подтверждается только после успешной синхронизации batch. При заполнении очереди применяется backpressure с context cancellation; partial/zero/invalid write и fsync error переводят sink в unhealthy и отклоняют текущие и ожидающие запросы. В событии есть request/decision IDs, service/stage, caller, actor (когда достоверно известен), action/outcome, resource/version, UTC timestamp и source IP provenance.

**Проверки.** Audit correlation, secret canaries, partial/zero write, fsync failure, restart с неполной последней строкой, PDP/PEP audit failure, отсутствие DTO при ошибке аудита.

**Ограничения.** Локальный файл не равен WORM/SIEM. Нет централизованной retention, tamper-evident цепочки, multi-process file locking и полного client device identity. Поэтому п. 1.11 — PARTIAL.

## G8 — функциональная безопасность и качество кода

**Проверки, прошедшие локально.** Unit/race suites; `staticcheck`; `golangci-lint`; `gosec` (0 findings); `govulncheck` (не обнаружил известной уязвимости в проверенном dependency graph на момент сканирования); Gitleaks; Trivy FS; Buf/OpenAPI checks; SBOM; negative tool fixtures; audit-check tests; mutation tests; шесть bounded fuzz targets по 10 секунд.

**Покрытие.** Свежий `go test -cover ./...` от 28.12.2026: ≥85% statements у `httpapi` (94.3%), `grpcapi` (93.5%), Edge (95.8%), PEP (90.9%), audit (87.2%), `dbconfig` (92.0%), `identity` (92.9%), `tlsutil` (88.8%), timing (88.2%) и buildinfo (100%). Ниже внутреннего ориентира остаются `auth/password` (69.2%), auth service (65.8%), `httpx` (67.2%), `ratelimit` (82.8%), `secureid` (71.4%), SDK (69.8%) и dev-pki (63.8%). PostgreSQL store показывает 0.0% в этом standalone-запуске, поскольку DB-зависимые integration tests пропускаются без `AUTHZ_TEST_DATABASE_URL`; отдельно `make test-integration` прошёл. Утилиты/генерируемые пакеты без тестов не следует трактовать как покрытые. Это statement coverage, не branch coverage и не регуляторная метрика.

**Открыто.** Независимое source/dataflow review, полная branch/coverage matrix и закрытие всех T/X/M не выполнены. Поэтому G8 остаётся PARTIAL.

**Дополнительные regression tests от 28.12.2026.** Усилены негативные и boundary cases для Argon2id inputs/parameters, login cancellation/hash-slot admission, idempotent synthetic seed fixtures, rotation preexisting session cookie, strict JSON (duplicate/unknown/nested malformed input), bounded rate limiter, opaque ID canonical encoding и SDK deny/unauthenticated response handling. Полные unit и race suites прошли; это улучшает regression coverage, но не заменяет branch/coverage matrix и независимое review.

## G9 — нагрузка, DAST, TLS и отказоустойчивость

**Исторический baseline до group commit.** Локальные профили 50/100/150/200 RPS на timing build проходили в отдельных прогонах; профиль 300 RPS не прошёл: фактическая скорость 212.36 RPS, p95 1294.61 ms, p99 1328.43 ms, unexpected error rate 28.01%. Повторные post-CRL прогоны 200 RPS дали смешанную картину: v2/v5/v7 PASS, v3/v4/v6 FAIL. Эти результаты сохранены в evidence как baseline.

**Изменение и новые результаты.** PEP `FileSink` заменён на bounded single-writer group commit: очередь 512, batch до 64 событий, окно сбора 1 ms. Каждое событие получает успех только после `fsync` своего batch; saturation ограничен очередью/context, write/fsync failure fail-closed, graceful shutdown дренирует принятые события. На свежей сборке прошли pure 200 RPS (12000/12000, 199.98 RPS, p95 17.72 ms, 0 errors), mixed 200 RPS + 0.1 login RPS (12000/12000, p95 17.72 ms, 0 errors; login 6/6, p95 127.48 ms) и pure 300 RPS (18000/18000, 299.97 RPS, p95 17.11 ms, 0 errors). Строгая сверка mixed 200 + pure 300 дала 30000/30000 PEP↔PDP correlations и 0 orphan/unmatched rows.

**Post-group-commit soak, 28.12.2026.** Повторный 100 RPS × 1800 s завершил 180000/180000 запросов (100.0 RPS), p50/p95/p99 12.14/16.07/18.62 ms, service p95 12.92 ms, client queue p95 4.61 ms, dropped = 0. Harness дал PASS при error rate 0.00222%; четыре дополнительных 401 совпали с абсолютным session TTL 30 min, потому что тест не обновляет статические cookies. Unauthorized success и invalid protected response — 0. Login load в этом прогоне выключен. Сводка и full-history audit correlation опубликованы в `docs/evidence/`.

**Audit/timing.** После soak full-history checker прошёл на 629897 PEP events: 629055 correlated, 842 unavailable (55 с committed PDP decision, 787 без него), 16 старых unmatched PDP fixture rows классифицированы, 0 unexplained PDP rows. На 180000 новых запросов timing deltas показывают 180000 PEP requests и 179804 fsync batches; mean PEP audit queue wait 1.259 ms (p95 upper ≤2 ms), audit write 0.089 ms, fsync 4.170 ms (p95 upper ≤5 ms, p99 upper ≤10 ms). Эти локальные значения не являются production SLA. 60-second и 30-minute single-host runs не доказывают HA/cross-host capacity или regulator compliance.

**Диагностика.** До изменения instrumented 200 RPS показал PEP `audit_lock_wait` mean 658.975 ms (mixed) и 764.112 ms (pure), при `audit_sync` около 5 ms; gRPC, PostgreSQL acquire/queries/commit были значительно быстрее. После group commit `audit_queue_wait` mean 1.600–1.737 ms, p95 upper ≤10 ms; fsync выполняется один раз на batch (1.31–1.92 events/fsync в этих тестах). В v7 PostgreSQL sampling ранее собрал 60 snapshots: 13 WAL sync wait, 1 WAL write wait, 0 lock wait; `track_io_timing` и `track_wal_io_timing` тогда были выключены. Нельзя отключать `fsync`, `synchronous_commit` или ослаблять PEP audit ради latency.

**DAST/TLS.** ZAP ограничивался 7 импортированными URL и активным профилем из 5 правил; в результатах были информационные alerts, это не полный authenticated DAST. testssl после hardening показал 1 HIGH `cert_revocation`, 2 WARN, 43 INFO и 39 OK. HIGH остаётся открытым.

**Отказоустойчивость.** Локальный resilience drill подтвердил 503 без DTO при недоступности PDP/DB, восстановление после снятия fault, сохранение revoke после рестарта БД и доступность активной сессии. Backup/restore drill воспроизвёл rollback hazard и подтвердил инвалидацию старой сессии до допуска трафика.

## G10 — supply chain и артефакты

**Выполнено.** Exact versions и module sums tools; go.mod verification; SAST/SCA/secrets scan; Trivy source/config/secret scan; CycloneDX module SBOM с `-licenses -test`; hardened PostgreSQL image. Автоматически определены лицензии 12 external components текущего Go package graph (4 MIT, 6 BSD-3-Clause, 2 Apache-2.0); полный resolved module graph содержит 51 entry и не прошёл индивидуальный legal review. У собственного модуля нет `LICENSE`, поэтому открытая лицензия не подразумевается. Fresh cluster проверен: UID 70, effective capabilities 0, `no-new-privileges`, read-only rootfs, network `none`, две непривилегированные роли, 0 role memberships.

**Открыто.** Независимый review лицензий транзитивных зависимостей и БДУ, production SBOM per release, signed provenance/attestation и release artifact reproducibility. Локальный SBOM не является подписанным provenance.

## G11 — сдача исходного задания

**Результат.** На свежей локальной сборке `make verify-local` завершился успешно. Обязательные сценарии исходного задания: owner A→A и B→B — 200; anonymous — 401; A→B и B→A — 404 с одинаковым внешним ответом для чужого/отсутствующего ресурса. Свежая E2E audit reconciliation — 10/10, 0 orphan. Дополнительно прошли PostgreSQL integration, DB TLS, SDK live workload, backup/restore и resilience drills.

**Ограничения.** Это локальная учебная приёмка. Чистая установка на независимой машине, внешний review, production PKI и полный release evidence matrix не закрыты. G11 считается PASS только для исходного задания, не для production release.

## G12 — промышленная эксплуатация (не выполнялась)

Перед реальным внедрением потребуется определить юридический статус оператора и применимость НПА, реальные потоки защищаемой информации/ПДн/КИИ, границу TOE и требования ОУД/СКЗИ, production PKI и certificate lifecycle, MFA/IdP, multi-instance rate limiting, HA PostgreSQL/fencing, backup/DR с доказанными RTO/RPO, централизованный WORM/SIEM/retention, эксплуатационные роли, incident response, внешний security assessment и разрешённый penetration test. Никакой из этих пунктов не считается выполненным по результатам локальных тестов.

## Зафиксированные архитектурные решения

Полные ADR находятся в [`docs/adr/`](adr/). Основные причины выбора:

1. **Разделение PDP/PEP:** policy decision не должен сам владеть бизнес-ресурсом; финальная проверка владельца выполняется там, где живут данные.
2. **Opaque session + PostgreSQL:** немедленная проверка отзыва важнее stateless token и локального cache allow.
3. **mTLS + явный workload scope:** сертификат устанавливает identity канала, но permission проверяется отдельно.
4. **Owner/version binding:** решение нельзя перенести на другой ресурс, другую версию или другой запрос.
5. **Audit before release:** protected DTO не отправляется до успешной регистрации события PEP.
6. **Small explicit policy:** внешний policy engine не добавлялся, поскольку текущий scope ограничен несколькими стабильными правилами и не требует отдельной распределённой policy-инфраструктуры.
7. **Synthetic in-memory orders:** бизнес-исполнение и постоянная бизнес-БД намеренно не моделируются; это ограничение, а не production-ready repository.

Архив первоначального монолитного плана сохранён в [`docs/baseline-v1/`](baseline-v1/); действующие документы и текущие статусы находятся в корне репозитория и `docs/`.
