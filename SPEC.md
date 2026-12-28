# Проект 1 — интегрируемый сервис аутентификации и авторизации

Версия 2.2, актуализация статуса 28.12.2026. G0/G1 закрыты в локальном объёме; G2 architecture/contracts baseline, G3–G7 учебная реализация существуют. Результаты и открытые gates G8–G12 — [VERIFICATION](docs/VERIFICATION.md), таблица исходного задания — [ACCEPTANCE](docs/ACCEPTANCE.md). Приоритет имеет [исходное задание — вариант 1](docs/ORIGINAL_ASSIGNMENT.md). [Исследование](RESEARCH.md), [нормативная карта](REGULATORY.md), [матрица трассировки](TRACEABILITY.md), [модель угроз](THREAT_MODEL.md), [план](IMPLEMENTATION_PLAN.md), [межсервисная защита](INTERSERVICE_SECURITY.md), [испытания](SECURITY_TESTING.md), [DFD](docs/architecture/DFD.md), [STRIDE](docs/architecture/STRIDE.md), [ADR](docs/adr/), [HTTP contracts](api/openapi/), [gRPC contract](api/proto/authz/v1/authorization.proto). Предыдущая версия сохранена в docs/baseline-v1.

## 1. Цель и пределы

Самостоятельно разворачиваемый Go auth-service, принимающий решения о доступе в интересах подключаемых сервисов, и независимый demo-orders-service, доказывающий исходные три сценария задания на реальном межпроцессном взаимодействии. Два заранее зарегистрированных синтетических клиента и два известных поручения. Допуск к шагу подтверждения — чтение разрешённой проекции, не подписание, не подтверждение волеизъявления и не исполнение. За рамками: реальная идентификация, платежи, электронная подпись, внешние финансовые интеграции, полноценная сертификация, автоматическое соответствие всей НФО.

Цель интегрируемости — независимый API, отдельное хранилище, конфигурация доверия, версионируемые контракты, Go SDK и руководство подключающего сервиса. Не разрабатывать универсальный Keycloak и не внедрять OAuth-сервер с нуля. Производственный профиль — отдельные условия, а не утверждение, что учебный релиз сертифицирован.

## 2. Архитектурный контракт

```text
Browser / demo client -> HTTPS demo edge (one origin)
  /v1/login, /v1/logout -> auth-service public HTTPS
  /v1/orders/...        -> demo-orders-service (PEP)
                              |
                              | gRPC v1 + mTLS
                              v
                          auth-service (PDP + local identity)
                              |
                          auth PostgreSQL
                          users, sessions, service registry,
                          policy version, PDP decision audit
demo-orders-service -> own immutable fixtures / own repository
                   -> independent PEP audit sink
```

Edge — минимальный доверенный маршрутизатор, конфигурационный компонент, не PDP. Backend ingress принимает запросы только от аутентифицированного edge по отдельному mTLS-профилю; это отдельный scope от internal Check. Auth public HTTP и private gRPC — разные listeners и allowlists. Внутренние listeners не публикуются наружу. Cookie host-only принадлежит одному origin; edge не логирует и не преобразует credentials в клиентский identity header. Другие продукты подключаются через версионируемый gRPC contract и SDK после его реализации; для независимого домена/SPA потребуется отдельный интеграционный профиль с проверенным IdP/BFF, не распространять cookie между доменами.

- Auth-service владеет идентификацией, credentials, сессиями, registry вызывающих workloads, версией политики и журналом решений. Не читает бизнес-БД, не получает суммы/реквизиты, не исполняет поручения.
- Demo-orders — PEP, единственный владелец принадлежности и содержимого поручения. На входе получает идентификатор ресурса и cookie, достаёт только owner/version metadata из своего trusted repository, вызывает PDP, затем независимо получает минимальный DTO по (id, verified principal, version). Никогда не сериализует защищённые данные до проверки и обязательного аудита.
- PDP проверяет сессию из auth store, identity вызывающего workload из проверенного mTLS сертификата, допустимость action/resource namespace и trusted metadata PEP. Правило версии 1: активная сессия + активная учётная запись + разрешённый caller/action + owner == verified principal. Не верит переданному браузером user_id. Доверенный PEP входит в модель доверия; компрометированный PEP не может считаться безопасным за счёт PDP.
- PAP v1: статическая валидируемая конфигурация service registry/правил, смена через review/release, deny по умолчанию. Нет публичной CRUD админки. В будущем возможно внешнее IAM, RBAC/ReBAC, policy engine, управляемое делегирование.
- Отдельные DB credentials. В demo допускаются immutable fixtures вместо отдельной БД orders; auth-service использует PostgreSQL с миграциями и первичным чтением сессии. Один кластер допустим для демо при отдельных ролях/базах; общее бизнес-хранилище запрещено. Memory adapter только для unit tests или отдельно обозначенного smoke mode, не основной стенд.

## 3. API v1 и семантика

| Интерфейс | Контракт |
|---|---|
| HTTPS POST /v1/login | [OpenAPI v1](api/openapi/auth.v1.json): строгий bounded JSON, проверка synthetic credentials, `204` + новый opaque cookie; одинаковый `401` для неверных данных; `429` при лимите. |
| HTTPS POST /v1/logout | [OpenAPI v1](api/openapi/auth.v1.json): отзыв на сервере; `204` только при подтверждённом результате; очищает cookie. Отсутствующая сессия идемпотентна. |
| HTTPS GET /v1/orders/{order_id}/confirmation | [OpenAPI v1](api/openapi/orders.v1.json): владелец `200` + минимальный DTO; без сессии `401`; чужой/отсутствующий `404` одинакового вида; зависимость недоступна `503`, без DTO. HEAD и все mutation methods не входят в контракт. |
| Internal gRPC authz.v1.AuthorizationService/Check | [Protobuf v1](api/proto/authz/v1/authorization.proto): opaque credential только в `x-session-token` metadata по mTLS; action, namespace/id, trusted owner, tenant и resource version в typed request. Caller из TLS, не из request. Выход: ALLOW/DENY/UNAUTHENTICATED, verified subject для authenticated outcomes, decision_id, policy_version, timestamp и полная binding echo; UNKNOWN/unspecified недопустимы. UNAUTHENTICATED → HTTP 401; authenticated resource DENY → 404; transport/store/audit/protocol/caller configuration error → 503. Ошибка RPC не равна allow. |
| Internal health/readiness | Отдельный технический listener/network scope, без секретов, без bypass; readiness отражает способность принимать безопасные решения. |

Не вводить произвольную REST проверку права из браузера, API передачи пароля между сервисами, неподписанные identity headers, повторное применение решения к другому запросу. G2 contracts versioned; `make contracts-check` runs Buf lint/build and semantic OpenAPI checks. Before a published v1 changes, run `buf breaking` against the last released schema and reserve removed field numbers/names.

## 4. Обязательные требования и расширения

AUTH-01: оба владельца получают своё поручение. AUTH-02: без действительной сессии отказ. AUTH-03: перекрёстный отказ без данных. AUTH-04: субъект из auth-service, не input. AUTH-05: трассировка п. 1.10/1.10.1/1.11, сценарий, механизм, тест, evidence и обоснование N/A в TRACEABILITY.md. Для p. 1.11 device/source metadata сохраняет provenance; в web demo используется только наблюдаемый trusted source IP, User-Agent не считается уникальным device ID, IMSI/IMEI/телефон не собираются. AUTH-06: код, тесты, README, make run/make check. Дополнительно:

| ID | Приёмка |
|---|---|
| MS-01 | Два независимых бинарника, private API, отдельные границы хранения, публичные контракты и SDK; повторная интеграция тестовым PEP. |
| MS-02 | mTLS в обе стороны, точный SAN/allowlist + права caller по namespace/action; чужой/просроченный/неверный сертификат отклоняется. |
| MS-03 | Нет cached allow; после подтверждённого revoke новые Check отклоняют старый token на любой реплике; уже авторизованные read-only запросы могут завершиться. |
| MS-04 | PEP применяет решение только к тому же вызову/ресурсу/версии/действию, повторно ограничивает выборку verified principal. При изменении версии или ошибке отказ. |
| MS-05 | Timeout, partition, DB/audit error, invalid response, перегрузка не приводят к выдаче данных. |
| MS-06 | Два связанных audit events: решение PDP и enforcement PEP, action, stage, outcome, caller, actor если известен, UTC, request/decision ID, наблюдаемое устройство/источник с provenance. Без credentials и payload. |
| MS-07 | TLS/credentials/DB migrations/конфигурация проверяются, секреты не в образах и логах, операции ограничены ресурсами. |
| MS-08 | Локальные SAST/SCA/secret/SBOM, контрактные, негативные, fuzz/race, DAST, mTLS, load/chaos tests и независимый review; результаты привязаны к версии. |

## 5. Политика безопасности и производственные ограничения

Opaque token случайный (crypto/rand), хранение digest, абсолютный TTL 30 мин (проектный параметр), ротация после login, отзыв без воскресения stale write. Argon2id по измеряемым параметрам OWASP, dummy hash и bounded concurrency. Secure HttpOnly SameSite host-only cookie; CSRF для unsafe methods, no-store, bounded parsers. PostgreSQL транзакции, параметризованные запросы, отдельные миграционные и runtime роли, первичное чтение сессии; никакого read replica/cache с задержкой отзыва в MVP. Проверяем локально минимум два auth instances с общим auth store. Подробнее в INTERSERVICE_SECURITY.md.

Нормативно обязательный для задания baseline — исходная публикация 757-П п. 1.10 и 1.11. Раздельно сохраняется будущая редакция и условные требования ЦБ, ФСТЭК, ФСБ. Обычный TLS/mTLS, Argon2id и Postgres не сертификаты СКЗИ, ОУД или соответствия; до промышленной эксплуатации необходимы анализ применимости, границы оценки, approved crypto profile, инфраструктура и предусмотренные процедуры. Статусы проверок до кода — PLANNED.


## 6. Custody integration profile (v2.3, 26.12.2026; TARGET)

Сохраняются AUTH-01–06, MS-01–08, текущие API и независимый запуск. Это дополнительный TARGET-профиль для потенциальной интеграции в custody-систему; он не входит в исходное задание, не расширяет автоматически scope реализации и не объявляет уже реализованным ни один контроль. Общие границы интеграции описаны в [INTEGRATION](docs/INTEGRATION.md), целевой security boundary — в [SECURITY_TARGET](docs/SECURITY_TARGET.md). Внешние проектные спецификации намеренно не являются зависимостями этого самостоятельного репозитория.

- AUTH-C01: scoped subject/tenant/workload/action/resource/version, deny-by-default, минимальная выдача данных, revocation без stale allow. Подключение custody API через отдельный integration profile (не переиспользовать demo session cookie между доменами).
- AUTH-C02: аутентификация и доступ к созданию/чтению withdrawal intent не равны подтверждению перевода. Финансовая политика и approvals остаются отдельным доменом. AuthZ не владеет signing keys, balances, approvals или nonce.
- AUTH-C03: issuer identity, versioned binding и freshness решения; при изменении owner/resource/version не переиспользовать старый ALLOW; повторная проверка на границе исполнения. Отдельные principals для customer, operator, approver, signer и auditor; запрет самоодобрения в целевом financial policy.
- AUTH-C04: mandatory correlated PDP/PEP audit и безопасный отказ при недоступности критических dependencies, partition, invalid protocol, audit write failure; не логировать credentials или raw intent.
- AUTH-C05: reproducible tests: cross-tenant/BOLA, expired/revoked token, wrong peer identity, stale decision, audit failure, two service replicas and PostgreSQL concurrency. Матрица controls/evidence сохраняется в TRACEABILITY.md, будущие финансовые проверки — в общем C5.

До внешней эксплуатации: отдельный утверждённый IdP/MFA/step-up profile, credential recovery, operator separation, distributed audit/retention, DR, rate/capacity and independent review; регуляторный профиль зависит от статуса и фактических операций ЦД. Не строить production IdP самостоятельно как побочный эффект тестового задания. Отсутствующий или непройденный тест — OPEN/BLOCKED, не PASS.
