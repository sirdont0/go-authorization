# План реализации security-first Go-сервиса — проект 1

Дата: 17.12.2026. Статус: план до разработки; ни один тест сервиса пока не запущен. Базовые требования: [SPEC.md](SPEC.md). Архитектурное исследование: [RESEARCH.md](RESEARCH.md). Нормативная база и условные контуры: [REGULATORY.md](REGULATORY.md). При расхождении приоритет у исходного задания, далее — уточнения этого плана.

## 1. Результат и принципы

Нужен небольшой, полностью обозримый сервис для двух заранее созданных синтетических клиентов и двух поручений. Единственная финансовая функция — чтение представления своего поручения на этапе допуска к подтверждению; подтверждение, подпись, исполнение, регистрация реального пользователя, счета, платежи, интеграции и промышленная сертификация исключены. Цель не количество функций, а безопасность каждого пути обработки, воспроизводимость и трассировка к норме.

Результат сдачи: Go-код, тесты, README, одна команда запуска и одна проверки, таблица требований, краткая история принятия решений и применения ИИ. Дополнительный результат: воспроизводимый security evidence pack, процесс РБПО по выбранным практикам ГОСТ Р 56939-2024, задел для ОУД 4 без заявления о соответствии. Реальное прохождение регуляторного контроля зависит от области эксплуатации; критерии промышленного допуска выделены в REGULATORY.md.

Принципы:
- минимальная доверенная кодовая база, deny by default, least privilege, server-side authorization;
- не добавлять функций, пока не закрыт security gate предыдущего этапа;
- тесты отрицательных сценариев обязательны наравне с положительными;
- все внешние входы, включая зависимости, CI, настройки, ответы ИИ, считаются недоверенными;
- не внедрять криптографические примитивы, секреты и финансовую логику вне задания;
- любое исключение сканера — адресное, с доказательством, сроком и ответственным; не снижать защиту для прохождения проверки.

## 2. Предлагаемая архитектура и стек

```text
Client A / Client B (independent cookie jars)
        | HTTPS, opaque session cookie
        v
net/http: limits / request id / origin checks
        | identity validated server-side
        v
auth.Session -> auth.Principal
        |
        v
orders.AccessConfirmation(principal, orderID)
        | scoped immutable lookup (ownerID, orderID)
        v
allowed minimal DTO / uniform denial
        |
        +--> Audit sink (structured decision before protected response)
```

Фиксация контрактов:

| Компонент | Базовый выбор | Условие изменения |
|---|---|---|
| Язык / runtime | Go 1.27 с актуальным security patch, отдельный go.mod | Проверить поддерживаемую версию в день bootstrap; закрепить точный patch. Локальный 1.24.13 обнаружен в предыдущем исследовании, не использовать для сдачи без обновления. |
| HTTP | net/http, ServeMux, httptest | Другой router только если появится объективное ограничение. |
| Auth | Argon2id через x/crypto/argon2; dummy hash; bounded input | Параметры по benchmark, фиктивные данные. |
| Сессия | SCS v2.9.0 — предварительный кандидат; in-memory | Подтвердить версию, исходник, лицензии, уязвимости и семантику commit/revoke. Не делать свою криптографию. |
| Авторизация | Явное owner-scoped правило в orders use case + repository | Не использовать JWT, Casbin, OpenFGA как замену проверки владельца. |
| Защита HTTP | TLS на loopback, http.CrossOriginProtection, cookie flags, таймауты | Установить минимальную версию TLS 1.2 или 1.3, описать совместимость; предпочтительно 1.3 для демо. |
| Аудит | JSONL sink с error return и проверкой записи | Синхронный контролируемый sink; промышленный защищенный сборщик за рамками. |
| Хранилище | Immutable fixtures и in-memory sessions | Не вводить БД, пока нет потребности в персистентном доменном состоянии. |
| Клиент | curl/HTTP-клиент, тестовые сценарии; UI опционален | В задании фронтенд не нужен. Если появится — html/template, CSP, обязательный UI test. |

Предварительное уточнение RESEARCH.md: начинать с абсолютного TTL 30 мин и отключенного idle timeout (минимум записей при GET). Idle timeout 10 мин из исследования — дополнительная опция после доказательства корректного отзыва. Не считать TTL нормативным предписанием. Если SCS не обеспечивает нужную семантику в выбранном режиме, на этапе 4 либо корректно ограничить операции хранения/синхронизировать обновление, либо заменить адаптер на простую серверную непрозрачную сессию с crypto/rand, атомарным хранилищем и TTL, покрыв весь жизненный цикл тестами. Решение задокументировать в ADR.

### API (контракт до начала кода)

| Route | Поведение |
|---|---|
| POST /login | Strict JSON с login/password, успешный 204 + новый cookie; ошибочный 401 с одинаковым сообщением. При злоупотреблении 429. Не отражать input. |
| POST /logout | Отзыв токена в серверном store, очистка cookie, 204. Идемпотентность для отсутствующей сессии выбрать и явно тестировать; при ошибке store не выдавать успешный logout. |
| GET /orders/{id}/confirmation | Владелец 200 + JSON своего поручения; неаутентифицированный 401, чужой и отсутствующий 404 с одинаковым безопасным представлением; недоступность обязательной защиты 503. |
| HEAD /orders/{id}/confirmation | Проходит ровно тот же контроль или явно отклоняется; проверить особенности ServeMux. Не раскрывает чужой объект через headers. |
| Остальное | Безопасный 404/405; нет альтернативного route выдачи поручений, POST подтверждения, служебных pprof/expvar/health с секретами. |

Защищенные ответы Cache-Control: no-store; строгий Content-Type, X-Content-Type-Options, при необходимости CSP/frame-ancestors. Код 401/404 — инженерное решение; проверить корректность применимых HTTP semantics без фиктивной Bearer/Basic challenge. Не логировать query/raw URL. Проверять доступ даже при известном, коротком и угадываемом ID.

### Предлагаемая структура

```text
task-1-authorization/
  SPEC.md
  RESEARCH.md
  REGULATORY.md
  IMPLEMENTATION_PLAN.md
  README.md
  SECURITY.md
  Makefile
  go.mod
  go.sum
  .gitignore
  cmd/server/main.go
  internal/auth/           # credentials, sessions, principal
  internal/orders/         # domain, scoped repository, use case
  internal/audit/          # event schema + sink
  internal/httpapi/        # router, handlers, config, middleware
  internal/testutil/       # synthetic fixtures, deterministic tests
  scripts/                 # reproducible demo/check/evidence
  docs/
    REQUIREMENTS.md
    THREAT_MODEL.md
    SECURITY_DEVELOPMENT.md
    SECURITY_TARGET_DRAFT.md
    ARCHITECTURE.md
    adr/
    TRACEABILITY.md
    OPERATIONS.md
    AI_USAGE.md
  evidence/                # sanitized reports (generated; ignore raw logs)
```

Не нужно создавать по документу на каждую маленькую функцию: компактные документы допустимо объединять, если идентификаторы требований и доказательства сохраняются. Не модифицировать соседние проекты, родительский go.mod и родительский Git. Корень Git уже был обнаружен выше учебной папки; перед любыми SCM-операциями проверить границы. Не публиковать задание и код на внешний сервис без разрешения.

## 3. Полный порядок реализации и security gates

Обозначения: G0–G10 — критерии перехода; T01–T22 — тесты из RESEARCH.md; X01–X16 — дополнительные проверки ниже. Каждый этап заканчивается коротким diff/review, обновлением матрицы и результатом PASS/FAIL/BLOCKED/NOT RUN. Доказательства относятся к конкретному изменению и версии. Гейт считается пройденным только при наличии фактического результата, не по описанию намерения.

### Этап 0. Requirements / нормативная базовая линия (G0)

Вход: исходное задание, SPEC, RESEARCH, REGULATORY. Пока никаких исходников.

Работы:
1. Зафиксировать учебный профиль организации и точную границу: NFO-standard, A/B, synthetic, read-only, один процесс, нет реальной финансовой операции.
2. Описать A (обязательное), B (добровольная мера), C (условное промышленное), D (неприменимое) для CB01–CB19 и LAW01–LAW17.
3. Перенести п. 1.10–1.11 в атомарную TRACEABILITY: ID, редакция/страница, точная краткая выдержка, область и причина, угроза, механизм, тест, evidence, остаточный риск, статус. Отдельно 2027 изменения.
4. Определить критерии приемки и договоренности по статусам, audit fields и ограничениям TLS; не смешивать требования 757-П, OWASP, ГОСТ и проектные решения.

Инструменты: официальный портал ЦБ, нормативные тексты, Росстандарт, БДУ, Markdown/машиночитаемый CSV/JSON; небольшой локальный скрипт проверки уникальности ID и связей.

G0: каждый подпункт 1.10/1.11 разобран; каждый обязательный контроль имеет тест или явный критерий документального подтверждения; N/A обоснован; неизвестный тип реальной НФО не скрыт. Матрица не обещает полной сертификации. Выход: REQUIREMENTS/TRACEABILITY, список ADR.

### Этап 1. Security development environment и supply chain baseline (G1)

Работы:
1. Проверить git root, дерево, инструкции и текущие версии; создать изолированный Go module. Не обновлять глобальный toolchain и соседние проекты без согласования.
2. Установить/выбрать поддерживаемый Go (точный patch), зафиксировать go/toolchain, проверять выбранный toolchain, GOPROXY/GOSUMDB и go.sum; не отключать checksum verification для public modules.
3. Добавить .gitignore для binaries, coverage, private TLS keys, raw audit logs, локальных env, cache. Использовать least privilege; только синтетические данные.
4. Pin версий всех инструментов; GOTOOLCHAIN/скачивание проверить явно. Локальный скрипт bootstrap с проверяемыми источниками и checksums. Не скачивать и не исполнять случайные install.sh.
5. Локальный Makefile с единым check, явными exit codes, fail if required tool absent. Если используется CI, workflow минимальных permissions, checkout/actions pin по проверенным SHA, не выдавать secrets PR от недоверенных веток, не запускать непроверенные артефакты. На текущем этапе CI локальный, внешний CI только если появляется разрешенный отдельный repo.
6. Правила safe coding: errors checked, context/timeouts, no raw secrets/logs, no unsafe/cgo без ADR, no unbounded goroutine/allocations, no raw user-supplied path, code review mandatory для security-critical boundary. ИИ не получает production keys/PD и не является независимым аудитором.

Инструменты: go version/env/list/mod verify, gofmt, go vet, staticcheck, Gitleaks, git status/diff, Go checksum DB, pin manifest, локальный security check.

G1: чистый module build/test на пустом каркасе; все используемые инструменты идентифицированы и pinned; Gitleaks на области проекта без утечек; README bootstrap воспроизводим; no external secrets. Отчет окружения/версий и SECURITY_DEVELOPMENT.md. Соответствие ГОСТ 56939: темы среды, управления конфигурацией, 5.8, 5.15–5.17.

### Этап 2. Threat modeling и security architecture (G2)

Работы:
- Активы: identity, credentials/hash, session token, order data/owner, audit, TLS key, source code, build artifacts.
- DFD и boundaries: браузер/curl ↔ HTTP ↔ auth/order ↔ store/audit; отдельно developer/CI/dependencies/artifact. Угроза, нарушитель, предпосылка, влияние, мера, тест, остаточный риск.
- STRIDE + OWASP API1 BOLA, API2, API3, API4, API5; дополнить ГОСТ Р 58412 угрозами цепочки разработки и актуальными БДУ записями, если найдено точное соответствие. Не назначать случайные ID БДУ.
- Inventory всех public routes, headers, body fields, cookies, config vars, filesystem paths, network listeners, error responses, logs. У каждого интерфейса — ограничения и отказ.
- ADR: opaque vs JWT/IAM, ownership vs RBAC, SCS vs минимальный adapter, TLS vs промышленный СКЗИ, audit fail-closed, данные in-memory. Черновое ЗБ с TOE boundary, assumptions, security objectives и ссылками на требования (не формальное Security Target).

Инструменты: Mermaid/Markdown, OWASP ASVS 5.0.0, BDU, ГОСТ 56939 §5.7/58412, peer design review. Отдельный adversarial read-only review модели при наличии второго проверяющего.

G2: каждая угроза высокого риска имеет preventive/detective control и тест; нет неописанного public интерфейса; определено, что находится вне TOE, где доверие к ОС/клиенту, что происходит при отказе. Артефакты THREAT_MODEL/ARCHITECTURE/ADR/SECURITY_TARGET_DRAFT.

### Этап 3. Доменная политика и неизменяемые данные (G3)

Работы: определить типы UserID/OrderID, Order, Principal, ConfirmationView. Два независимых пользователя, два известные тестовые ID. Scoped repository возвращает только запись по паре (ownerID, orderID); не экспортировать альтернативный unscoped lookup. Проверять principal, действие и активность; отсутствие, несоответствие и ошибки не дают доступ. Вернуть copy/value, исключить произвольную мутацию; DTO формировать явно. Денежная величина integer minor units, без float и реальных данных.

Проверки:
- Unit tests политики и репозитория: полная матрица субъектов/объектов, пустой/неизвестный subject/order, неверное действие, ошибка хранилища; property test allow iff valid owner.
- T06/T07/T21: клиентские данные не меняют owner или trusted principal, GET-подготовка не меняет fixture; минимальная проекция.
- X01: временный локальный mutation test — в тестовом/изолированном варианте удалить owner predicate, убедиться, что негативный тест падает; вернуть исходное состояние и повторить. Не оставлять ослабленную реализацию.

Инструменты: testing, go test -race, go vet, gosec, staticcheck, go test -coverprofile; ручной review всех путей чтения.

G3: все unit/property tests и race pass, ни один путь без owner scope не найден; mutation ловится. В случае SQL вместо memory добавлять parametrized query и отдельную интеграцию, но не сейчас.

### Этап 4. Credentials и session lifecycle (G4)

Работы:
1. Установить pinned x/crypto, измерить Argon2id на целевом железе (OWASP baseline 19 MiB, t=2, p=1; уточнить параметры по замерам), независимые случайные соли, constant-time comparison. Проверка размера параметров, фикстуры, dummy hash для unknown login. Не хранить plaintext credentials в production-like конфиге; тестовые пароли описать как известные synthetic fixtures.
2. Строгий bounded login parser: ограничение body 8 KiB, длины login/password, Content-Type, неизвестные и дублирующиеся поля, trailing tokens. Не логировать raw input. Запретить доверенные user_id из запросов.
3. Изучить исходники SCS и store на выбранном tag: generation entropy, hash storage, load/save, timeout, RenewToken, Destroy, concurrency. Настроить абсолютный TTL 30 мин, cookie __Host-session, Secure, HttpOnly, SameSite=Strict, Path=/, без Domain, без remember-me.
4. Successful login: удалить старое прикладное состояние, сменить token, записать verified ID; не допускать half-authenticated session при любой ошибке. Logout: отозвать запись, удалить cookie, отказать повтору сохраненного токена.
5. Разобрать гонку параллельного запроса и logout/relogin. Инвариант: после завершенного logout ранее отозванный токен не может получить новую авторизацию или быть повторно сохранен stale writer. Уже начатый до отзыва read-only ответ может завершиться, если отдельно не введен более строгий барьер. Нужен deterministic test через channels/barrier/injected store. Если SCS commit способен восстановить отозванную сессию, исправить адаптер или заменить, не маскировать проблему тестом на обычный logout. Не включать idle refresh до подтверждения безопасности.
6. Защита от abuse: ограничение по источнику/нормализованному login и глобальному параллелизму Argon2; bounded counters и cleanup; одинаковое поведение известных и неизвестных пользователей. Не блокировать аккаунт навсегда. Ограничить объем session store, корректная деградация при заполнении. Не доверять forwarded IP.

Проверки: T08–T12, T20; X02 fault injection на каждой операции store; X03 тест oversize login/семафор/ограничение памяти; X04 logout/relogin race по барьерам; X05 restart инвалидирует все прежние токены. Проверить не только cookie jar, но replay старого значения. Clock должен быть контролируемым, где библиотека позволяет; не полагаться на длинные sleep.

Инструменты: source review pinned SCS, testing/httptest, go test -race, benchmark -bench/-benchmem, go fuzz для parsers, govulncheck. Внешний IAM и JWT не нужны.

G4: корректный identity и lifecycle, fail-closed при ошибках, no resurrection, ограниченная нагрузка; все тесты с копиями старых cookies проходят. Benchmark с параметрами и bounded capacity приложен, значения не выдаются за нормативные.

### Этап 5. HTTP integration и transport hardening (G5)

Работы:
- Три endpoint по контракту, method routing, trusted context, auth до lookup, no-store, минимальные uniform errors, request ID server-side. Не полагаться на UI. Reject unexpected methods, ambiguous inputs, duplicates и неподдерживаемый Content-Type. Не вводить CORS; CrossOriginProtection для unsafe methods login/logout, проверять Origin/Sec-Fetch-Site и документировать ограничения небраузерных запросов.
- HTTP server: ReadHeaderTimeout, ReadTimeout, WriteTimeout, IdleTimeout, MaxHeaderBytes, body limit, graceful shutdown, loopback-only by default. Не отражать URL/Host в HTML/redirects. Если public bind когда-либо разрешат, отдельный gate.
- TLS fixture: локальный сертификат с SAN localhost/127.0.0.1, закрытый ключ с ограниченными правами, доверие к тестовому CA/сертификату через --cacert/явное trust store. Не использовать curl -k как штатный способ. Сертификат не в репозитории. Никаких внешних сервисов и реальных ключей.
- Ошибки и паники: технический сигнал без raw secret, generic 500/503; не отдавать уже сериализованные protected bytes до успешного обязательного audit. Нет публичной диагностики с подробностями.

Проверки: T01–T08, T13–T14, T18–T20 на реальном router через httptest.NewTLSServer и две cookie jars; X06 матрица path variants, encoded path, method, Host/query/header, invalid body; X07 TLS valid/invalid CA, cookie flags; X08 проверка response schema и absence protected markers. Обязательно сравнить статусы, body, релевантные headers для чужого и отсутствующего; не утверждать равенство тайминга только по этому тесту.

Инструменты: httptest, curl, Go integration tests, OpenSSL или Go test cert helper, race detector, fuzz.

G5: A→A/B→B 200, anonymous 401, A→B/B→A 404 без данных; невозможность обхода альтернативным методом/маршрутом, валидация TLS и CSRF. Нельзя считать middleware unit test достаточным. Выход — контракт API и интеграционные evidence.

### Этап 6. Журналирование, мониторинг и ошибки (G6)

Работы:
- Типизированный audit event: timestamp UTC, request_id, event/action, stage_code, actor_id если verified, source_ip (RemoteAddr), outcome, reason enum. Различать AUTHENTICATION и AUTHZ_CONFIRMATION; фиксировать клиентское действие и итог решения. IP — наблюдаемое сведение, не физический уникальный ID.
- Отдельный JSONL sink с синхронизацией конкурентных записей, проверкой write error/partial write, безопасным открытием пути, 0600/0700, без HTTP-доступа. Не смешивать с debug logs, не писать пароль, hash, token, cookie, заголовок Authorization, protected order data и raw input.
- При обязательном событии допуска: успешная запись до отправки protected response; если запись/синхронизация по выбранной durability policy невозможна, 503 и безопасный operational signal. Указать, различаем ли запись в OS buffer и fsync; базово для небольшого демо рассмотреть Sync на security events и измерить. Ошибка записи deny не превращается в allow. Не объявлять журнал абсолютно неизменяемым и не утверждать доказательство фактической доставки клиенту.
- Лимиты файлов/диска, обнаружение отказов, понятный локальный мониторинг. Если disk full — не удалять историю молча; документировать stop/fail-closed. Для демо описать retention и safe cleanup, при production отдельный защищенный sink, ротация, retention/legal hold, time sync и независимая копия.

Проверки: T15–T17, X09 concurrent JSONL validity/sequence; X10 short write, unwritable/disk failure simulation, no protected data on response; X11 secret canaries/forged X-Forwarded-For/log injection; X12 safe restart/recovery and access permissions. Проверить, что scanner reports не содержат сырые секреты.

Инструменты: encoding/json, os, sync, injected writer, httptest, go test -race, Gitleaks, ручная сверка аудита.

G6: журнал каждого обязательного сценария содержит ожидаемые поля и не раскрывает чужие сведения; ошибки аудита предотвращают выдачу защищаемых данных; restart и модель durability описаны. Связь 757-П 1.11, частичный задел 1.12.

### Этап 7. Security verification / adversarial review (G7)

Работы:
1. Статический анализ всего исходного дерева проекта: go vet, staticcheck, gosec. Сохранить форматы результатов, triage, повторный запуск после исправлений. Проверка бизнес-логики вручную отдельно: dataflow от request/session к principal к repository к response, все альтернативные пути, ошибки, race, audit ordering.
2. SCA: go mod verify, go list -m -json all, govulncheck, SBOM CycloneDX (cyclonedx-gomod), при наличии OSV-Scanner или Syft/Grype для пакетов/образа. Проверить базу БДУ и advisories по прямым зависимостям с учетом версии, не считать отсутствие CVE доказательством безопасности.
3. Secret scan: Gitleaks на файлах этого проекта и его истории только если она изолирована; не сканировать чужой родительский repo. Синтетические пароли обозначить узким исключением только при реальном false positive.
4. Fuzz targets: strict JSON login parser, order ID, malformed cookie/headers, route parsing по возможности; bounded time and input, сохранять reproducer в testdata/fuzz. Дополнительно property tests cross-owner access, race repeated. Не использовать реальные адреса или атаки на сторонние системы.
5. Локальный DAST: ZAP baseline/passive scan только своего TLS стенда, при необходимости локальные активные проверки в строго ограниченной конфигурации. Не выдавать baseline scan за полное тестирование на проникновение; отдельно authenticated access matrix (A/B), автоматический API-тест и ручная проверка.
6. Отдельный review по коду человеком/другим агентом с read-only scope, не самоутверждение автором. Список findings: severity, affected code, reproducible trigger, control, fix, retest. Устранить in-scope дефекты; если независимый проверяющий недоступен, явно отметить, не называть его проверку пройденной.

Проверки: все T01–T22, X01–X12, X13 scanner verification, X14 clean install/reproducibility; целевой негативный suite. Security-critical policy/session/audit branches должны быть покрыты тестами и прослеживаться по report; не устанавливать произвольный процент как эквивалент стандарта. Рекомендуемое внутреннее целевое покрытие: не ниже 85% statements для security-critical пакетов, обязательны все перечисленные отказные ветви независимо от процента; если не достигнуто — review причины и дополнительных тестов.

G7: нет открытых критических/высоких и достижимых известных уязвимостей, влияющих на стенд, все обязательные тесты PASS; каждый результат анализа triaged, исправления повторно проверены. Если required scanner недоступен или БД stale — BLOCKED/NOT RUN, не подменять успехом. Остаточные риски низкой/средней критичности документировать и согласовывать. Нет автоматического waiver.

### Этап 8. Сборка, безопасная поставка и эксплуатационная документация (G8)

Работы:
- Отдельный release target из зафиксированного исходного состояния, pinned toolchain/deps, go build -trimpath, записать go version -m бинарника и commit/manifest. Не обещать битовую воспроизводимость пока она не измерена; сравнивать build hashes на одинаковом окружении, фиксировать различия.
- Формировать SBOM и checksum manifest, желательно подпись/проверка provenance в подходящей среде (опционально Cosign/SLSA, без выдачи это за российскую ЭП/СКЗИ). Все release artifacts привязать к source version.
- Руководство установки, запуска, TLS trust, login A/B, logout/replay, аудит, остановка, ограничения in-memory, защита secrets, аварийное отключение. SECURITY.md: куда сообщить о проблеме, классификация и retest. Не имитировать реальные уведомления регулятору.
- Отказ от лишнего Docker по умолчанию. Если нужен Docker: non-root, pinned base image digest, read-only rootfs при возможности, минимальные capabilities, .dockerignore, Trivy/Grype image scan и проверка SBOM; проверить runtime и TLS/audit mount.

Проверки: X14 clean isolated checkout, X15 artifact hash/build metadata и совпадение проверяемого binary, запуск на loopback; graceful shutdown, restart, отсутствие production secret. X16: провести локальное учение по инциденту (подозрение на утечку сессии): отзыв токена, проверка отказа повторному запросу, поиск события в журнале, фиксация triage и восстановление нормальной работы без отправки данных вовне.

Инструменты: Go build, go version -m, sha256sum/shasum, CycloneDX, при container — Trivy/Syft; scripts/check и scripts/demo.

G8: один воспроизводимый запуск из чистого состояния, один автоматический check, артефакты проверены, ограничения известны; нет реальных данных или ключей. ГОСТ 56939 темы сборки, поставки, 5.20.

### Этап 9. Приемка и evidence pack (G9)

Работы:
- Финальная таблица на 1–2 страницы: положение 757-П → применимость → сценарий → ожидаемое поведение → тест → фактический результат. Отдельно полный TRACEABILITY с CB/LAW/ASVS, версиями и остаточным риском.
- Проверка всех deliverables из исходного задания; ручной live demo по инструкции, проверка логов и отказов, независимый повтор команды check при возможности.
- Краткий README: задача, architecture choices, альтернативы, нормативные границы, запуск/проверка, известные ограничения; отчет использования ИИ только по фактически сделанному, пример исправленного или отвергнутого предложения, человек проверяет первоисточник и тесты. Роли агентов указывать только если реально были.
- Связать evidence с хешем/версией исходников и бинарника; не использовать старые результаты после изменения затронутого компонента.

G9: три обязательных сценария фактически проходят, выбранные расширенные gates PASS, все skipped/blocked обозначены; документы соответствуют коду, независимый reviewer не нашел нерешенных дефектов высокой критичности либо отсутствие проверки явно заявлено. Никаких заявлений о сертификатах. Выход — готовый учебный проект.

### Этап 10. Поддержка и production readiness (G10, за пределами сдачи)

Периодически: переоценка уязвимостей Go/deps, БДУ/OSV/Go DB, обновления, регрессия, актуальность НПА, threat model и attack surface при изменениях. План реагирования на уязвимости и инциденты: intake → triage → mitigation → patch → retest → release → notification если применима. План вывода неподдерживаемой версии и безопасного уничтожения секретов. ГОСТ 56939 §5.23/5.25.

Для промышленной НФО: установить вид организации, уровень защиты, область КИИ/ИСПДн, применимые crypto и банковские процессы; оценить ГОСТ 57580, определить TOE/ОУД или схему сертификации, согласовать СКЗИ/ключевое хозяйство, внешние организации и отчетность. Провести требуемую независимую оценку и пентест инфраструктуры, обеспечить эксплуатационные процессы, реальные доказательства восстановления и мониторинга. Это отдельный релизный барьер — нельзя считать закрытым учебными тестами.

## 4. Конкретный инструментарий и назначение

Версии фиксируются на G1 после проверки release/advisories и совместимости с Go; здесь не выдаются не проверенные номера версий. Инструменты не обязаны быть сертифицированными для учебной работы, но вопрос допустимости инструментария при формальной оценке согласовывается с оценщиком. Все ссылки ниже — upstream.

| Tool | Вид проверки | Этап / ограничение |
|---|---|---|
| gofmt, go vet | Форматирование, типовые дефекты | G1–G9; не находят все security bugs |
| [staticcheck](https://staticcheck.dev/) | Go static analysis | G1/G3–G7 |
| [gosec](https://github.com/securego/gosec) | SAST Go | G3–G7; SARIF/JSON, triage |
| [govulncheck](https://go.dev/doc/security/vuln/) | SCA с учетом reachability известных Go vulns | G1/G4/G7/G10; свежесть DB, exit codes |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secret scan | G1/G6/G7; scope только проект |
| [cyclonedx-gomod](https://github.com/CycloneDX/cyclonedx-gomod) | SBOM Go | G7/G8; version/hash |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Дополнительная SCA | G7/G10, optional если не дублирует ценность |
| [ZAP](https://github.com/zaproxy/zaproxy) | Локальный DAST | G7, не доказательство отсутствия BOLA |
| [Go fuzz](https://go.dev/doc/security/fuzz/) | Parser/path robustness | G4/G5/G7, corpus + bounded time |
| Go race detector | Data races | G3–G9; не доказывает отсутствие логических race |
| Go testing/httptest | Unit/integration/property | Все runtime gates, ключевые negative tests |
| [БДУ ФСТЭК](https://bdu.fstec.ru/) | Российские сведения об угрозах/уязвимостях | G2/G7/G10; ручная корреляция с точной версией |
| [Trivy](https://github.com/aquasecurity/trivy), [Syft](https://github.com/anchore/syft) | Image/config/SBOM | Только если есть container; не вводить контейнер ради сканера |
| [Cosign](https://github.com/sigstore/cosign) | Подпись/проверка артефактов | Опциональный G8, не регуляторная ЭП |
| [OWASP ASVS](https://github.com/OWASP/ASVS), [WSTG](https://github.com/OWASP/wstg) | Checklist и методика | G0/G2/G7, выбранные V6/V7/V8 и web/logging controls |

Не добавляем SonarQube, SIEM, Kubernetes, Vault, WAF, HSM или полноценную IAM только для галочки. Для реального контура некоторые могут быть полезны после отдельного анализа, но не заменяют owner policy и тесты. Для закрытого промышленного репозитория проверять политику внешних SaaS/AI и скачивания зависимостей.

## 5. Проверки: полная рабочая матрица

Все Txx уже определены в RESEARCH; здесь этапы и привязка. Статус всех строк: PLANNED.

| IDs | Проверка | Gate |
|---|---|---|
| T01/T02/T03 | Собственный объект, анонимный отказ, чужой отказ в обе стороны | G3/G5/G9 |
| T04/T05/T06 | Изоляция сессий, единообразный отказ, spoofed identity | G3/G5 |
| T07/T08 | Read-only инвариант, invalid cookie | G3/G4/G5 |
| T09/T10/T11/T12 | Fixation, expiry, logout/replay, конкурентный revoke | G4/G7 |
| T13/T14 | Все routes/методы, TLS/cookies/DTO/errors/no-store | G5 |
| T15/T16/T17 | Аудит, отсутствие секретов, injected errors / source IP | G6 |
| T18/T19/T20 | Некорректный вход, CSRF, abuse limits | G4/G5 |
| T21/T22 | Property/race/fuzz и dependency/toolchain | G3/G7 |
| X01 | Негативный тест обнаруживает отсутствие owner check (mutation в изолированной копии) | G3 |
| X02 | Каждый store failure не выдает полномочия; ошибка logout не скрыта | G4 |
| X03 | Bounded login body, rate limits, Argon2 concurrency, store capacity | G4 |
| X04 | Revoke/renew vs stale writer, controlled barriers | G4 |
| X05 | Перезапуск инвалидирует старые opaque tokens | G4/G8 |
| X06 | Path/method/headers/query/parser ambiguity и отсутствие обходных маршрутов | G5 |
| X07 | TLS trust failure/valid trust, cookie configuration, no downgrade | G5 |
| X08 | Проверка response schema и absence foreign markers | G5 |
| X09 | Конкурентный журнал — каждая строка parseable и ожидаемая | G6 |
| X10 | Audit short write/error/Sync failure: защищённое представление не выдаётся | G6 |
| X11 | Нет password/token/hash/foreign data, log injection safe | G6 |
| X12 | Права файла/каталога, restart, ошибка открытия, локальная durability | G6 |
| X13 | SAST/SCA/secret scans, корректная обработка exit codes, triage | G7 |
| X14 | Clean setup + complete check + demo | G7/G8/G9 |
| X15 | Build metadata, manifest, checksum и linkage к исходникам | G8 |
| X16 | Mock incident drill: revocation, evidence, triage, safe recovery, без внешнего уведомления | G8/G9 |

Таблица доступа (HTTP, отдельные клиентские cookie jars):

| Session | order A | order B | nonexistent |
|---|---|---|---|
| A | 200 A only | 404 generic | 404 generic |
| B | 404 generic | 200 B only | 404 generic |
| None | 401 | 401 | 401 |
| Invalid/expired/revoked | 401 | 401 | 401 |

Дополнительно при невозможности обязательного контроля — fail-closed без DTO. При malformed ID может применяться предварительное безопасное отклонение, но не раскрытие существования. Для каждого теста сохранять предусловия, request, ожидаемый/фактический результат, проверку side effects и audit.

## 6. Команды, которые должны появиться при реализации

Публичный интерфейс разработчика:

```bash
make run
make check
```

make run генерирует только локальные demo fixtures/TLS при необходимости, выводит адрес и расположение журнала без секретов, слушает loopback. make check запускает обязательный unit/integration/static/security suite с сохранением результатов и ненулевым кодом при ошибках. Не запускать настоящий публичный сервис автоматически в test suite. Дополнительно make demo / make evidence / make security-deep — необязательные удобные targets, не замена двум требуемым.

Предлагаемые внутренние команды (точные flags зафиксировать после выбора версий и реализации, не утверждаем что они уже существуют):

```bash
go version
go mod verify
go list -m -json all
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
go test -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
staticcheck ./...
gosec ./...
govulncheck ./...
```

gofmt check — сравнение списка файлов с gofmt -l, исключение только generated/vendor при обосновании. Fuzz запускать по одному конкретному пакету/target, например go test ./internal/httpapi -run '^$' -fuzz '^FuzzLoginParser$' -fuzztime=30s, после появления функции. Минимальный bounded smoke fuzz можно включить в check, extended fuzz — отдельный security-deep. Обязательные инструменты install/bootstrap pin и проверка наличия. При offline режиме разрешено выполнить offline unit/race отдельно, но онлайн SCA не помечать PASS.

Gitleaks dir . (в выбранной версии уточнить flags) выполнять строго в корне task-1-authorization; git history scan только при отдельном репозитории и подтвержденной области. SBOM generation и DAST — локально с зафиксированной версией, sanitized evidence. Сетевые сканеры только localhost test instance, без production endpoints.

## 7. Формат доказательств, policy качества и контроль изменений

Пример manifest (создается только после выполнения):

```text
evidence/<release-or-run-id>/
  manifest.json           # source hash, toolchain, tools, UTC, OS, checks
  traceability.md         # links to evidence/test IDs
  tests.jsonl             # go test -json
  race.log
  coverage-summary.txt
  sast.sarif
  sca.json
  sbom.cdx.json
  secrets-sanitized.json
  dast-summary.md
  findings.md
  acceptance.md
  checksums.txt
```

Manifest: ID проверки, version inputs, command (без secrets), exit code, status, path, sha256, timestamp, reviewer (если был). Не хранить raw cookies, synthetic/private keys и произвольный вывод без санитизации. Сохранять failing test evidence и retest linkage. Не подменять оригинальный отчет инструментов отредактированным «PASS». Изменения отмечать в матрице: что затронуто, какие тесты устарели, что требуется повторить.

Проектные блокирующие условия:
- хотя бы один обязательный сценарий не проходит;
- критическая/высокая security finding, в том числе BOLA, spoofing, session resurrection, выдача данных после обязательного audit failure;
- достижимая известная уязвимость с существенным риском без устранения;
- потеря/утечка секретов, непроверенный TLS, неограниченный Argon2 abuse;
- требуемая проверка не выполнена или stale report;
- код/документация расходятся, неполная матрица применимых требований;
- непроверенная сборка или не воспроизводится clean setup.

Средние/низкие — triage, срок, владелец, rationale и residual risk. Уровень severity определяется последствиями и эксплуатационной достижимостью, а не только названием scanner. Дефект, приводящий к доступу чужого клиента, блокирует даже при отсутствии CVE. Изменение требований/архитектуры/версий повторно запускает соответствующие gates, независимо от того, кто сделал изменение (человек или ИИ).

## 8. Приемочная последовательность для преподавателя

1. Запуск одной командой, доверие локальному TLS.
2. Получить сессию A, показать собственное поручение и минимальный DTO; получить независимую B и показать B.
3. Запросить оба известных ID без аутентификации; увидеть отказ и отсутствие данных.
4. A запрашивает B, B запрашивает A; оба отказа, те же ответы что для отсутствующего объекта, подмена user_id не помогает.
5. Logout A, повтор сохраненного cookie; отказ.
6. Показать безопасные audit events для allow/deny, actor, stage и источник, отсутствие секретов; при ошибке аудита — отказ.
7. Запустить make check, открыть итоговый отчет с тестами/анализами; проследить 1.10 и 1.11 до конкретных test cases.
8. Объяснить, почему отсутствуют подписание и реальный KYC, почему СКЗИ и ОУД не заявлены, какие контроли добавлены добровольно.

## 9. Backlog, зависимости и работа ИИ

| Work item | Dependencies | Exit evidence |
|---|---|---|
| W00 Requirements | Исходное задание | G0 |
| W01 Bootstrap | W00 | G1 |
| W02 Threat model/architecture | W00, W01 | G2 |
| W03 Domain policy | W02 | G3 |
| W04 Auth/session | W02, W01 | G4 |
| W05 HTTP | W03, W04 | G5 |
| W06 Audit | W02, W05 (schema can be designed earlier) | G6 |
| W07 Verification | W03–W06 | G7 |
| W08 Release | W07 | G8 |
| W09 Acceptance | W08 | G9 |
| W10 Maintenance | W09 / production scope | G10 conditional |

W03/W04 допустимо разрабатывать параллельно при предварительно утвержденном Principal contract и disjoint file scopes; HTTP и audit integration — один владелец общих файлов. Для небольшого проекта последовательная реализация тоже рациональна. Независимый review — отдельный read-only workstream после интеграции, не дублирование автора. Все агенты работают только в task-1-authorization; изменения соседних проектов запрещены. Не передавать конфиденциальные данные в облачные сервисы. После каждого этапа фиксировать изменения/проверки/открытые риски. В AI_USAGE.md указывать только реально выполненные роли, источники, исправления и проверки человеком.

## 10. Готовность к началу разработки

Входные материалы созданы: исходная спецификация, первое исследование, расширенная нормативная карта и настоящий план. Не выполнены: bootstrap, установка инструментов, фиксация точных версий, код, тесты, полный нормативный аудит, независимые оценки. Предлагаемые TTL, API, audit fail-closed, in-memory store, Go version и gates являются инженерным выбором, который можно уточнить на G0/G1; не выдавать их за буквальные требования регулятора.

Следующий конкретный шаг при разрешении на реализацию: W00/G0 — превратить нормативную карту в рабочую трассировку обязательных требований и зафиксировать интерфейсы; затем W01/G1 — создать безопасный минимальный каркас и воспроизводимый check pipeline. До этого исходный код не пишем. Цель сдачи — полностью проверенный учебный сервис с обоснованными ограничениями, а не формальная аттестация всей финансовой организации.
