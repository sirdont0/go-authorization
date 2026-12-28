# G1 — фактический результат bootstrap и проверок

Дата: 25.12.2026 · Host: macOS 27.0, darwin/arm64 · Статус: локальный developer/security baseline PASS.

> Это исторический снимок начального G1, а не описание текущего состояния всего проекта. На тот момент сервисы ещё не были реализованы. После G3–G7 добавлены runtime dependencies, PostgreSQL, mTLS, PEP/PDP, SDK и E2E. Текущие результаты — в [VERIFICATION](docs/VERIFICATION.md), этапы — в [IMPLEMENTATION_HISTORY](docs/IMPLEMENTATION_HISTORY.md).

## Toolchain и scope

- Go `go1.27.5`, установлен в пользовательский cache `~/Library/Caches/routeforge/toolchains/go1.27.5`; официальный архив `go1.27.5.darwin-arm64.tar.gz` проверен по SHA-256 `fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0`.
- На дату снимка `go.mod` использовал временный `example.com/authorization-service`, `go 1.27.0`, `toolchain go1.27.5`; runtime dependencies ещё отсутствовали. После создания приватного GitHub repo 28.12.2026 module path заменён на `github.com/sirdont0/order-confirmation-authorization`; G3–G7 добавили зависимости и `go.sum`. Лицензия исходного кода проекта не выбрана.
- Wrapper `scripts/go.sh` всегда переключает cwd на этот каталог и проверяет точный toolchain; `GOTOOLCHAIN=local`. `go env GOMOD` подтверждён как `task-1-authorization/go.mod`; родительский `go.mod` не используется и не изменялся.
- Восемь инструментов собраны из точных Go modules и лежат в `.tools/bin` (игнорируется Git). Module sums, версии и direct licenses записаны в `tools.lock.yaml`; `scripts/verify-tools.sh` сверяет module path, version и h1 checksum через `go version -m`.

| Tool | Version | Direct module license | Проверка версии |
|---|---:|---|---|
| Staticcheck | v0.8.2 | MIT + `LICENSE-THIRD-PARTY` notice | PASS |
| golangci-lint | v2.16.0 | GPL-3.0-or-later | PASS; только локальный dev tool, не включать в продуктовый runtime/image |
| gosec | v2.31.0 | Apache-2.0 | PASS |
| govulncheck | v1.11.0 | BSD-3-Clause | PASS |
| Gitleaks | v8.30.1 | MIT | PASS |
| Buf | v1.76.0 | Apache-2.0 | PASS |
| Trivy | v0.77.0 | Apache-2.0 | PASS |
| CycloneDX GoMod | v1.12.0 | Apache-2.0 | PASS |

Проверены license files прямых модулей. Полный license inventory транзитивных зависимостей инструментов не выполнялся; перед bundling/redistribution бинарников требуется отдельная проверка. Tool module sums проверяются Go checksum database (`sum.golang.org`).

## Фактически выполненные проверки

| Команда / сценарий | Результат | Примечание |
|---|---|---|
| `make bootstrap-go` | PASS | Повторный запуск корректно распознал установленный Go 1.27.5. |
| `make tools` | PASS | Все 8 инструментов установлены локально, затем verifier подтвердил версии и module sums. |
| `make tools` | PASS | Все 8 инструментов установлены локально; version verifier завершился успешно. |
| `make tools-check` | PASS | 8/8 точных module/version/sum совпали. |
| `go test ./...` | PASS | `internal/platform/buildinfo`. |
| `go test -race ./...` | PASS | Минимальный пакет. |
| `go build ./...` | PASS | Компиляция минимального scaffold. |
| `make build` | PASS | Добавлено в обязательный `make check`. |
| `make mod-verify` | PASS | Go module cache verification; runtime module list пока пуст. |
| `go vet ./...` | PASS | Нет замечаний. |
| Staticcheck | PASS | Нет замечаний на текущем исходном коде. |
| golangci-lint | PASS | `0 issues`. |
| gosec | PASS | `0 issues`, 1 Go source file. |
| govulncheck | PASS | `No vulnerabilities found` для текущего пустого runtime dependency graph и Go 1.27.5. |
| Gitleaks | PASS | Скан проекта: `no leaks found`. |
| Trivy FS | PASS | `go.mod`: 0 vulnerabilities; 0 detected misconfigurations; secret scan clean. DB/checks bundle скачаны в пользовательский cache. |
| CycloneDX GoMod | PASS | SBOM сформирован в игнорируемый `evidence/go.mod.cdx.json`. |
| `make check` | PASS | Полный обязательный локальный pipeline завершился с exit code 0. |
| `make tools-smoke` | PASS | Staticcheck, golangci-lint, gosec, Gitleaks, Trivy и govulncheck обнаружили контролируемые synthetic findings; Buf принял корректный proto и отклонил некорректный; CycloneDX создал SBOM для fixture с dependency. |
| `git diff --check` и shell/Python syntax | PASS | Нет whitespace errors; shell scripts и smoke script синтаксически корректны. |
| Markdown links / traceability coverage | PASS | Локальные ссылки существуют; CB01–19, LAW01–17, AUTH-01–06, MS-01–08 отражены. |

Govulncheck negative fixture использует специально уязвимую тестовую версию `github.com/golang-jwt/jwt/v4 v4.4.2`; scanner обнаружил `GO-2025-3553` в `Parser.ParseUnverified`, исправленная версия в advisory — v4.5.2. Fixture создаётся во временном каталоге и не добавляется в проект.

## Ограничения и оставшаяся работа

- Docker Compose CLI `v2.40.3-desktop.1` и Docker daemon доступны (текущий Engine `29.1.3`). Контейнерный build, PostgreSQL, миграции, mTLS между реальными процессами и E2E ещё не запускались: Dockerfile/Compose topology и runnable services относятся к G4–G6.
- Это минимальный buildinfo scaffold, а не работающий auth-service. Нет пользователей, паролей, сессий, policy, API, PEP/PDP, audit persistence или SDK.
- G0 matrix — инженерная интерпретация учебного scope. Независимый юрист/ИБ специалист её не проверял; реальная applicability 152-ФЗ/КИИ/СКЗИ/лицензий/ОУД 4 не установлена.
- Не проводились performance benchmark, независимый code audit, pentest, production crypto evaluation или formal certification.
- G2 следующий: DFD/STRIDE detail, ADR по session/policy/edge/store, versioned OpenAPI + Protobuf contract и compatibility tests.
