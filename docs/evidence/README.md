# Опубликованные сводки проверок

В этот каталог попадают только небольшие обезличенные summaries, которые полезны для ревью проекта. Полные локальные результаты, raw logs, HTTP request/response captures, локальные сертификаты, `.env.local`, временные БД, scanner workspaces и build artifacts остаются в корневом каталоге `evidence/` и других локальных каталогах, исключённых из Git.

Все значения относятся к синтетическому локальному стенду на 28.12.2026. Они не являются независимым аудитом, SLA, подтверждением промышленной capacity или заключением о соответствии регуляторным требованиям. Команды воспроизведения и ограничения приведены в [отчёте верификации](../VERIFICATION.md).

| Summary | Что подтверждает | Источник локального результата |
|---|---|---|
| [Assignment audit](../verification-submission.json) | 10 PEP events сопоставлены с 10 PDP rows; 2 allow, 4 denied, 4 unauthenticated, без orphan rows | `make verify-local` / `scripts/audit-check.py` |
| [Authorization mutations](authorization-mutations.json) | Обнаружены искусственные удаления owner-check и в PDP, и в PEP | `make test-authorization-mutations` |
| [Backup/restore](backup-restore.json) | Старый session token остаётся запрещён после восстановления БД; новый token работает | `make test-backup-restore` |
| [PostgreSQL hardening](postgres-hardening.json) | Свежий кластер работает с непривилегированным UID, без capabilities и с read-only root filesystem | `make test-postgres-hardening` |
| [Performance summary](performance-summary.json) | Исторические неудачные повторы и новые успешные pure/mixed 200 RPS и pure 300 RPS после bounded group commit; отдельно отражён старый 30-минутный soak с ошибками | `scripts/load-local.py` и stage timing snapshots |
| [Group-commit audit correlation](audit-group-commit.json) | 30 000 свежих PEP events сопоставлены с 30 000 committed PDP decisions; полный локальный history также проверен, 0 unexplained rows, 16 известных legacy fixtures классифицированы отдельно | `scripts/audit-check.py --baseline` и full-history run |
| [Post-group-commit 30-minute soak](post-group-commit-soak-100-rps-20261228.json) | 100 RPS × 1800 s, 180000/180000 completed, p95 16.07 ms, p99 18.62 ms, 0 dropped; 4 дополнительных 401 на границе 30-minute session TTL описаны в verification report | `scripts/load-local.py` + edge/PDP/PEP timing endpoints |
| [Post-soak full-history audit correlation](audit-correlation-post-soak-20261228.json) | 629897 PEP events, 629055 correlated, 0 unexplained PDP rows; 16 legacy unmatched fixture rows классифицированы отдельно | `scripts/audit-check.py` |
| [Dependency license detection](dependency-license-detection.md) | Предварительная CycloneDX license detection для 12 external package-graph components; полный transitive legal review остаётся открытым | `make sbom` (`cyclonedx-gomod -licenses -test`) |
| [CycloneDX SBOM](go.mod.cdx.json) | 12 external package-graph components с license evidence; root module не имеет опубликованной лицензии | `make sbom` на source commit `0bbbb318` |

Сводки намеренно не содержат credentials, client tokens, private keys, raw network captures, host-specific paths или персональные данные. Для новых прогонов обновляйте summary только после проверки соответствующего локального evidence и сохраняйте исходные raw artifacts вне Git.
