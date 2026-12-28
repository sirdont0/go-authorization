# G0 — первичная модель угроз проекта 1

Версия 0.1 · 25.12.2026 · Статус: baseline для архитектурного проектирования, не завершённая оценка угроз.

Связанные документы: [SPEC](SPEC.md), [TRACEABILITY](TRACEABILITY.md), [INTERSERVICE_SECURITY](INTERSERVICE_SECURITY.md), [SECURITY_TESTING](SECURITY_TESTING.md).

## 1. Цель и границы

Защитить синтетические данные двух клиентов и их поручений на технологическом участке чтения проекции подтверждения. Основная цель безопасности — исключить выдачу чужого/несанкционированного DTO и не выдавать данные при недоверенной идентичности, ошибке PDP/PEP, хранилища или обязательного аудита.

В модели два независимых сервиса: **auth-service** — identity/session/PDP; **demo-orders-service** — бизнес-владелец данных и PEP. Доверенный demo edge маршрутизирует браузерный HTTPS и аутентифицируется перед backend ingress. Auth-service не читает orders repository; orders-service не читает auth DB. Между PEP и PDP — gRPC/mTLS. Локальный стенд использует только синтетические учётные записи, сертификаты и поручения.

Вне модели: реальные финансовые сообщения, подписание/исполнение операций, платежи, реальная идентификация/биометрия, внешние IdP, production KMS/СКЗИ, реальные персональные данные и полноценная инфраструктура НФО. Их появление требует новой оценки.

## 2. Активы и цели защиты

| Актив | Владелец | Цель |
|---|---|---|
| Сессионный bearer token и его digest | Auth-service | Конфиденциальность токена, корректные TTL/revoke, отсутствие replay/resurrection |
| Synthetic credentials/password hashes | Auth-service | Не раскрывать исходные значения; ограничить brute force и hashing resource use |
| Principal identity / account state | Auth-service | Только verified subject; нельзя подменить request-полем |
| Service registry, caller scope, policy version | Auth-service | Доверенная идентичность workload, deny-by-default, controlled change |
| Order fixture, owner, resource version, protected DTO | Orders-service | Целостность, конфиденциальность, owner isolation, отсутствие изменения на GET |
| PDP decision audit и PEP enforcement audit | Соответствующие сервисы | Полнота и корреляция доступных событий, отсутствие секретов |
| TLS private keys / trust bundle / test CA | Локальный стенд | Не попадать в Git, логи или образ; ротация/отзыв в тестах |
| Source/build/toolchain/dependencies/artifacts | Разработчик / build pipeline | Целостность, воспроизводимость, происхождение и уязвимости |

## 3. Компоненты и границы доверия

1. **Browser → edge (public HTTPS):** браузер контролирует cookie и все входные поля/headers. Edge — доверенный компонент после собственной настройки; удаляет spoofed forwarding/identity headers, задаёт ограничения и не логирует credentials.
2. **Edge → auth public ingress / orders backend ingress:** только аутентифицированный edge workload; отдельные listener/scopes, TLS certificate identity, никакого direct public bypass.
3. **Orders PEP → Auth PDP (private gRPC/mTLS):** сертификат аутентифицирует workload, но сам по себе не даёт permission; PDP отдельно проверяет registry, namespace/action scope и session.
4. **Auth → auth PostgreSQL:** единственный владелец данных users/sessions/registry/policy/audit; runtime role минимальна, миграционная роль отдельна.
5. **Orders → orders repository + PEP audit:** единственный владелец поручений и owner/version facts; PDP не получает суммы/реквизиты и не имеет DB-доступа.
6. **Build/developer → toolchain/dependencies/artifacts:** исходники, инструменты и пакеты — supply-chain boundary; внешние данные/README не являются инструкциями для исполнения.

## 4. Участники и допущения

- Анонимный внешний пользователь: может отправлять произвольные запросы, cookies, headers, IDs и payload.
- Клиент A/B: аутентифицирован, но может менять resource ID и пытаться получить чужие данные.
- Неавторизованный/скомпрометированный workload: может иметь собственную сетевую доступность или даже валидный сертификат, но не должен получить неразрешённые namespace/action.
- Скомпрометированный edge или PEP: повышенный риск, поскольку это доверенная часть; ограничивается least privilege и финальной выборкой, но не устраняется полностью.
- Оператор/разработчик: может ошибиться в конфигурации, выдать лишнее право, утечь тестовый ключ или заменить зависимость.
- Вредоносная/уязвимая зависимость или toolchain: может изменить поведение или артефакт.

Допущения v0.1: test CA/private keys не используются в production; identity клиента достоверна только после проверки серверной сессии; owner/version достоверны только из orders repository; исходный IP доверен только если получен от настроенного edge/transport, а не из произвольного HTTP header. Время и correlation ID создаются сервером.

## 5. Реестр угроз и контрольные проверки

| ID | Сценарий / STRIDE | Последствие | Контроль | Проверка |
|---|---|---|---|---|
| TH-01 | Анонимный запрос к protected route (Spoofing/EoP) | Утечка поручения | Нет сессии → 401; DTO не формируется | T01–T03, M01/M07 |
| TH-02 | Клиент A подменяет order ID на объект B (EoP/BOLA) | Чужие данные | PDP policy + финальный owner-scoped lookup в PEP | T01–T07, M01/M09 |
| TH-03 | Подмена `user_id`, owner, caller или `X-Forwarded-For` (Spoofing/Tampering) | Обход policy, ложный аудит | Principal только из auth store; caller только из mTLS; owner из repository; edge очищает headers | T04–T06, M06 |
| TH-04 | Утёкший/неизвестный/истёкший/revoked token, replay или stale replica (Spoofing/EoP) | Сессия используется после logout | Opaque token, digest store, absolute TTL, primary consistency, no cached allow, атомарный revoke | T08–T12, M07/M11/M12 |
| TH-05 | Валидный сертификат другого/отключённого workload (Spoofing/EoP) | Сервис вызывает чужой API | TLS identity + registry allowlist + namespace/action scope; disable caller распространяется на новые Check | M03/M05/M18 |
| TH-06 | PDP decision replay или TOCTOU между проверкой и чтением (Tampering/EoP) | Устаревшая/чужая проекция | Binding к caller/action/resource/version/request; PEP повторно выбирает по verified principal и version | M08–M10 |
| TH-07 | Auth/DB/network timeout или partition (DoS) | Обход проверки через fallback или отказ сервиса | Fail-closed, bounded deadlines, no cached allow, readiness и лимиты | M13/M14/M21 |
| TH-08 | PDP или PEP audit sink недоступен (Repudiation/Tampering) | Действие не прослеживается | Обязательная регистрация до выдачи DTO; явно разделённые decision/enforcement outcomes | T15–T17, M15–M17 |
| TH-09 | Высокая частота login/Check или oversized input (DoS) | CPU/RAM/DB exhaustion | Body/message limits, rate limits, bounded Argon2 concurrency, DB pool and deadlines | M21/M22 |
| TH-10 | Изменение fixture/owner/version или скрытая мутация при GET (Tampering) | Неверная принадлежность/целостность | Orders ownership, immutable fixture, version check, no mutation route | T06/T07/T14, M08/M09 |
| TH-11 | Токен, пароль, protected DTO или PII попадают в logs/metrics/errors (Information disclosure) | Компрометация сессии/данных | Redaction, no raw credentials/payload, bounded labels, no-store, sanitized reports | T15–T17, M17/M23 |
| TH-12 | Ошибка CA/SAN/EKU, истёкший сертификат или компрометация ключа (Spoofing/Tampering) | Подмена workload/канала | Explicit trust roots/SAN/EKU, private test PKI, rotation/disable, no plaintext downgrade | M03/M04/M18 |
| TH-13 | Dependency/toolchain/source substitution (Tampering/Supply chain) | Вредоносный build/artifact | Pinned Go/tool versions, go.sum/checksum DB, SCA, SBOM, source provenance, least-privilege build | G1, M23 |
| TH-14 | Ошибка конфигурации, слишком широкая policy или лишний route (EoP) | Обход PDP или admin exposure | Static reviewed registry, deny default, route inventory, no public policy CRUD/reflection | M05/M19/M20 |
| TH-15 | Компрометация доверенного PEP/edge (EoP/Information disclosure) | Доступ к полномочиям workload и пользовательским cookies | Минимальные scope, короткие deadlines, isolated DB/network, audit, no business access from PDP | M02/M05/M06/M19 | **Residual: trusted component compromise не устраняется одной PDP проверкой.** |
| TH-16 | Подмена/чрезмерный сбор device/source metadata (Spoofing/Privacy) | Ложная атрибуция, избыточные ПДн | Только trusted edge source; provenance; не считать UA device ID; не собирать IMSI/IMEI/телефон в demo | M06/M17; G0 legal review |
| TH-17 | Backup restore возвращает ранее revoked sessions (Tampering/EoP) | Воскресшая сессия | Restore gate: invalidate sessions / generation bump before traffic; tested recovery | M24 |

## 6. Ключевые security invariants

1. Ни один protected DTO не сериализуется до успешной аутентификации, проверки caller/policy, final scoped lookup и обязательного PEP audit.
2. Любой неизвестный статус, некорректный ответ PDP, timeout, DB/audit failure или неизвестный caller приводит к отказу; никогда к implicit allow.
3. Client-supplied `user_id`, `owner_id`, caller, source IP или device claims не являются источником истины.
4. Решение PDP связано с конкретным запросом, ресурсом, версией, действием и workload; PEP не использует cached/перенесённое разрешение.
5. Сессия считается отозванной для новых Check только после подтверждённого commit; новые Check на любой реплике после этого commit отказывают.
6. Аудит не содержит bearer token, пароль, raw request body, protected DTO или приватный ключ. Время, actor и источник имеют provenance.
7. GET не изменяет поручение и не исполняет/подтверждает финансовую операцию.

## 7. Остаточные риски и действия до production

- PEP и edge доверенные: компрометация workload, браузерной сессии или операторского ключа может раскрыть разрешённые workload данные; нужны hardening, isolation, incident response и независимая оценка.
- Device identifiers, source IP, cookies и security logs могут быть персональными данными в реальном контуре; определить основание, минимизацию, доступ, retention и уничтожение.
- Локальный mTLS на обычной Go TLS не равен сертифицированному СКЗИ; crypto applicability и termination boundaries решаются отдельно.
- Backup/restore, HA/fencing, audit durability/retention, SIEM и real RTO/RPO не подтверждаются локальным Compose.
- Модель v0.1 не является полной STRIDE/БДУ-оценкой; на G2 построить DFD, API/route inventory, abuse cases, оценить likelihood/impact и пересмотреть при каждом изменении границ.
- Legal applicability, TOE и ОУД/сертификация требуют реального владельца НФО/ИБ/юриста/оценщика; проектная документация не заменяет их решение.

## 8. G0 acceptance

- [x] Активы, trust boundaries, actors, основные злоупотребления и инварианты перечислены.
- [x] Для каждой угрозы задан контроль и проверяемый test ID.
- [ ] STRIDE/DFD детализация, severity scoring и независимая проверка — G2.
- [ ] Реальные организационные/правовые допущения подтверждены владельцем ИБ/юристом — только до production.
