# Опубликованные сводки проверок

В этот каталог попадают только небольшие обезличенные summaries, которые полезны для ревью проекта. Полные локальные результаты, raw logs, HTTP request/response captures, локальные сертификаты, `.env.local`, временные БД, scanner workspaces и build artifacts остаются в корневом каталоге `evidence/` и других локальных каталогах, исключённых из Git.

Все значения относятся к синтетическому локальному стенду на 28.12.2026. Они не являются независимым аудитом, SLA, подтверждением промышленной capacity или заключением о соответствии регуляторным требованиям. Команды воспроизведения и ограничения приведены в [отчёте верификации](../VERIFICATION.md).

| Summary | Что подтверждает | Источник локального результата |
|---|---|---|
| [Assignment audit](../verification-submission.json) | 10 PEP events сопоставлены с 10 PDP rows; 2 allow, 4 denied, 4 unauthenticated, без orphan rows | `make verify-local` / `scripts/audit-check.py` |
| [Authorization mutations](authorization-mutations.json) | Обнаружены искусственные удаления owner-check и в PDP, и в PEP | `make test-authorization-mutations` |
| [Backup/restore](backup-restore.json) | Старый session token остаётся запрещён после восстановления БД; новый token работает | `make test-backup-restore` |
| [PostgreSQL hardening](postgres-hardening.json) | Свежий кластер работает с непривилегированным UID, без capabilities и с read-only root filesystem | `make test-postgres-hardening` |
| [Performance summary](performance-summary.json) | Успешные и неуспешные повторы 200 RPS, 30-минутный soak и провал 300 RPS | `scripts/load-local.py` и `evidence/performance-diagnostics-200-rps.json` |

Сводки намеренно не содержат credentials, client tokens, private keys, raw network captures, host-specific paths или персональные данные. Для новых прогонов обновляйте summary только после проверки соответствующего локального evidence и сохраняйте исходные raw artifacts вне Git.
