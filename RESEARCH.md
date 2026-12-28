# Исследование open-source компонентов для интегрируемого auth-service

18.12.2026. Версия 2.0, проектные решения. [SPEC](SPEC.md) — обязательный архитектурный контракт; [INTERSERVICE_SECURITY](INTERSERVICE_SECURITY.md) — доверие и согласованность; [SECURITY_TESTING](SECURITY_TESTING.md) — инженерная проверка; [REGULATORY](REGULATORY.md) — нормативная база. Исходная подробная матрица 757-П и T01–T22 сохранена в [baseline-v1/RESEARCH](docs/baseline-v1/RESEARCH.md). Ниже новая архитектурная оценка, а не утверждение о проведённом тестировании сторонних продуктов.

## 1. Основной архитектурный выбор

Разделить identity/session, decision (PDP), enforcement (PEP), policy administration (PAP). Auth-service предоставляет версионируемую проверку доступа; demo-orders-service владеет бизнес-данными и обеспечивает enforcement. Gateway только маршрутизирует. Это позволяет повторно подключать другие продукты, не давать auth-service доступ ко всем БД и не строить общую точку хранения поручений.

Ключевая дилемма — где живёт ownership. Выбрана модель authoritative facts: проверенный PEP читает owner/version из своего источника, PDP сверяет их с проверенным субъектом и правами самого PEP, PEP применяет решение к той же версии и выполняет конечный scoped lookup. Это компактно, не требует синхронизации дублированных отношений, но доверяет сервису-владельцу. При необходимости недоверенных callers или кросс-сервисных отношений перейти к отдельному авторитетному relationship store с доказанной согласованностью. Не выдавать эту систему за защиту от компрометации самого PEP.

## 2. Identity, sessions и протоколы

| Компонент / upstream | Что исследовано | Решение и проверка |
|---|---|---|
| [SCS](https://github.com/alexedwards/scs), [API](https://pkg.go.dev/github.com/alexedwards/scs/v2), [релизы](https://github.com/alexedwards/scs/releases) | HTTP LoadAndSave, RenewToken, Destroy, HashTokenInStore, несколько store adapters. Подходит к классическому монолиту. | Кандидат только для browser adapter. Для gRPC Check важнее явно выделенный read-only session repository, отсутствующий stale commit. Проверить PostgreSQL store semantics и reuse без middleware. Если усложняет — минимальный domain session store с crypto/rand + digest + транзакции. Не писать криптопримитивы. |
| [Ory Kratos](https://github.com/ory/kratos), [whoami](https://www.ory.com/docs/reference/openapi/to-session) | Self-service identity, проверка HTTP session отдельным сервисом; удачный образец отделения identity от бизнес-логики. | Референс контракта, будущий внешний IdP. Полное внедрение сейчас добавляет enrollment/recovery/admin flows и конфигурацию. Проверить license конкретного self-hosted release. |
| [Keycloak](https://github.com/keycloak/keycloak), [документация](https://www.keycloak.org/documentation) | IAM, federation, OAuth/OIDC, user/session administration. | Внешний IdP для настоящей организации; не встраивать весь Keycloak в учебный проект. Прототипировать отдельный adapter только после MVP. |
| [Ory Hydra](https://github.com/ory/hydra), [Fosite](https://github.com/ory/fosite) | OAuth/OIDC server / SDK, не источник бизнес-ownership. | Если нужно выдавать стандартизованные OAuth credentials, рассматривать готовый AS; не реализовывать OAuth/PKCE/token endpoint самостоятельно ради демонстрации. |
| [golang.org/x/crypto/argon2](https://pkg.go.dev/golang.org/x/crypto/argon2) | Argon2id и независимые соли. | Использовать для учебных credentials; benchmark и memory budget, constant-time comparison. Не регуляторная криптография. |
| JWT vs opaque | JWT уменьшает необходимость обращения к session DB, но complicates revoke/audience/key lifecycle. | Opaque v1, primary lookup каждого Check; не хранить allow в кэше. RFC 9700 и 8705 — дополнительный baseline при будущем OAuth. |

Схема v1 не OAuth, и внутренний gRPC не объявляется RFC 7662 introspection. Для внешней федерации изучить OAuth 2.0 Security BCP (https://www.rfc-editor.org/rfc/rfc9700.html), mTLS-bound tokens (https://www.rfc-editor.org/rfc/rfc8705.html), token exchange (https://www.rfc-editor.org/rfc/rfc8693.html). Внешний identity adapter должен подтвердить issuer, audience, expiry, signature, account binding и согласованность отзыва; не доверять простому header с subject.

## 3. Движки авторизации

| Решение | Модель / интерфейс | Преимущество | Почему не core v1 / критерий расширения |
|---|---|---|---|
| Явное Go policy | Typed input, ownership, caller scopes | Прозрачная trusted code base, простая проверяемость, no policy runtime | Выбрать сейчас; при сложных политических правилах избегать их размазывания по handlers. |
| [Apache Casbin](https://github.com/apache/casbin) | Go library, RBAC/ABAC/ACL | Встраиваемый evaluator, policy tests без нового процесса | В v1 один предикат. Если десятки ролей/правил — сравнить matcher safety, adapter, concurrent updates, model version, deny precedence. |
| [OpenFGA](https://openfga.dev/) | Zanzibar-style ReBAC, API Check, auth models | Отношения user/resource/group, расширяемость делегирования | Требует синхронизации owner и FGA tuples. Higher consistency уменьшает риск stale cache, но проверять DB/failover semantics. Нужен контракт read-after-write и version, не просто флаг. |
| [SpiceDB](https://authzed.com/docs/spicedb/concepts/consistency) | ReBAC, CheckPermission, ZedToken | Управляемая свежесть решений, развитая модель отношений | Сложнее эксплуатации; нужен сохранённый ZedToken и lifecycle отношений. Сравнить с OpenFGA при реальной потребности в shared/delegated access. |
| [Ory Keto](https://github.com/ory/keto) | Relationship authorization | Go-based permission service; сочетается с отдельным IAM | Ещё одна сеть и storage authority. Не вводить до появления общей графовой модели. |
| [OPA](https://www.openpolicyagent.org/docs/) | Rego, policy/data, decision logs | Универсальный policy evaluation и управление политиками | Дополнительная нагрузка review Rego, policy bundle integrity, freshness, masking decision logs. Подходит сложным контекстным правилам и infrastructure policy. |

OpenFGA consistency: https://openfga.dev/blog/query-consistency-options-announcement ; SpiceDB read-after-write: https://authzed.com/docs/spicedb/concepts/read-after-write ; OPA decision logs: https://www.openpolicyagent.org/docs/management-decision-logs ; внешние факты OPA: https://www.openpolicyagent.org/docs/external-data .

Критерии будущего PoC (только при подтверждённой потребности): одинаковая A/B matrix, tenant isolation, deny by default, versioned policy rollout, revoke/read-after-write, audit masking, partition fail-closed, p95/p99 и memory/operational cost на идентичном железе. Проверить license, SBOM, advisory, upstream release/support, доступность локальной эксплуатации, ease of review и требования оценщика. Не ранжировать по количеству GitHub stars; не заявлять benchmark, которого не было.

## 4. Транспорт, хранение и эксплуатация

| Проект | Выбор |
|---|---|
| [grpc-go](https://github.com/grpc/grpc-go), [protobuf-go](https://github.com/protocolbuffers/protobuf-go) | Использовать; unary Check, typed protocol, context deadline, interceptors, TLS. Не открывать reflection публично. |
| [Buf](https://buf.build/docs/) | Локальные lint/build/generate/breaking, pinned local plugins; не публиковать схемы в registry без разрешения. |
| [SPIFFE/SPIRE](https://spiffe.io/docs/latest/spire-about/spire-concepts/) | Production candidate для attested workload identity и короткоживущих X.509 SVID. Не нужен для двух локальных процессов, не заменяет caller policy и сертифицированный СКЗИ. |
| [Envoy](https://www.envoyproxy.io/), [Ory Oathkeeper](https://github.com/ory/oathkeeper) | Референсы edge/external authorization; минимальный trusted edge в v1. Проверять fail-closed конфигурацию, no route bypass, header sanitization. Не делать mesh обязательным. |
| [PostgreSQL](https://www.postgresql.org/docs/current/transaction-iso.html), [pgx](https://github.com/jackc/pgx) | Основной auth store, primary reads, transactions, отдельные роли, no stale write. Обосновать DB constraints и миграции. Не выбирать ORM без причины. |
| Redis / Valkey | Возможный rate-limit/cache adapter позже. Не authoritative session/allow store v1: eviction, replication lag, failover и атомарность revoke требуют отдельного доказательства. |
| [Prometheus](https://prometheus.io/), [OpenTelemetry Go](https://opentelemetry.io/docs/languages/go/) | Минимальные метрики и redacted tracing; без экспорта на сторонний SaaS. |
| [OpenBao](https://openbao.org/), Vault | Future secret manager/PKI integration. Demo file mounts, ограниченные права, ротация. Проверять лицензию и поддерживаемые версии отдельно. |
| Docker Compose, [Testcontainers Go](https://golang.testcontainers.org/) | Target option for a future containerized deployment/test profile: backend binaries + PostgreSQL + edge on a private network with pinned digests. **Not the current demo topology:** local verification runs three Go processes on the host and PostgreSQL alone in Compose; see [API inventory](docs/architecture/API_INVENTORY.md). Tests still exercise real processes/DB/TLS, not mocks only. Kubernetes is not required for this scope. |

Go toolchain выбран и закреплён на G1: Go 1.27.5 (официальный darwin/arm64 архив, SHA-256 в tools.lock.yaml); Go 1.24.13 не используется проектом. Восемь CLI tools закреплены exact module versions + module sums, локально установлены в .tools/bin; direct license files проверены, golangci-lint — GPL-3.0-only и используется только как локальный dev tool. Полный аудит лицензий транзитивных зависимостей, third-party code review и formal evaluation не выполнялись.

## 5. Нормативные и инженерные источники

ЦБ: официальный реестр 757-П/7219-У https://cbr.ru/about_br/publ/vestnik-search/?stext=757-%D0%9F ; исходное задание требует именно 1.10–1.11. Разбор всех подпунктов и исключений сохранён в baseline-v1/RESEARCH и актуализирован в REGULATORY. ГОСТ Р 56939-2024: https://protect.gost.ru/gost/details/f3818925-a96f-4f55-96e9-46b44720ee64 ; текст https://normativ.kontur.ru/document?documentId=500102&moduleId=9 ; ГОСТ Р 57580.1: https://protect.gost.ru/gost/details/73023910-82ab-4b4a-bf57-e676497f30a3 . OWASP microservices: https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html ; architecture: https://cheatsheetseries.owasp.org/cheatsheets/Microservices_based_Security_Arch_Doc_Cheat_Sheet.html ; ASVS 5.0.0 и WSTG — дополнительные контрольные списки, не нормативные сертификаты.

## 6. Результат

Выбираем Go + net/http + gRPC/Protobuf + PostgreSQL + explicit Go policy + mTLS + отдельный audit в PDP/PEP. Сохраняем низкую сложность и вводим реальный контракт интеграции. Инструменты G1 установлены локально и их CLI/negative fixtures проверены; см. G1_BASELINE.md. Сравнительные performance/security тесты продуктов не проводились. Решения по SCS adapter, edge реализации и порогам нагрузки остаются Gate 2/9.
