# Запуск и эксплуатация

## Требования к окружению

Docker Engine или Docker Desktop с Linux-контейнерами, Docker Compose с поддержкой `gw_priority`, Bash, Python 3 с пакетом `cryptography` версии 42 или новее и curl. NET_ADMIN должен быть доступен firewall-контейнерам. Используемые подсети не должны пересекаться с существующими сетями Docker или маршрутами окружения.

```bash
docker version
docker compose version
python3 --version
curl --version
df -h .
```

## Первое включение

Все команды выполняются из корня проекта.

```bash
bash scripts/start.sh
```

Скрипт создаёт `.env` со случайными паролями, необходимые локальные каталоги и файл `runtime/db-host`. Затем проверяет конфигурацию, запускает PostgreSQL, транзакционно применяет повторяемую `db/schema.sql` к существующему или новому тому, настраивает роль чтения статистики `desk_monitor`, собирает образы и запускает сервисы с ожиданием готовности. При обновлении существующие заявки, события и пароли сохраняются; недостающие переменные мониторинга добавляются в `.env`.

Интерфейс доступен на https://localhost:8080. Перед первым доступом в браузере добавьте локальный CA в доверие выделенного профиля браузера и выждите 65 секунд после запуска HAProxy для защитной паузы WAF. Такая же пауза нужна после полного перезапуска HAProxy. Все процедуры настройки входа и проверки сертификатов приведены в [сетевой эксплуатации](network-security.md). Если Docker работает внутри виртуальной машины, первоначальную проверку выполняют из этой виртуальной машины.

Grafana доступна на https://localhost:3000 с тем же доверенным локальным CA и отдельной учётной записью `admin`. Первичный пароль создаётся в `.env` (`GRAFANA_ADMIN_PASSWORD`); существующий том Grafana сохраняет текущую учётную запись. Подробности см. в [мониторинге](monitoring.md).

Kibana доступна на https://localhost:15601 с учётной записью `desk_analyst` и паролем `SECURITY_ANALYST_PASSWORD` из `.env`. Для непрерывного сбора журналов выполните `python3 scripts/security_collect.py` в отдельном терминале. Правила, роли, объёмы хранения и проверка описаны в [мониторинге ИБ](security-monitoring.md).

После первого запуска создайте администратора командой `docker compose exec api python auth.py bootstrap-admin --username admin`. Пароль вводится дважды в интерактивном терминале и должен содержать 12–128 символов. Команда работает только с пустой таблицей учётных записей. При обновлении существующего тома схема применяется повторно; заведённые пользователи сохраняются. Остальными учётными записями управляет администратор через интерфейс.

Файл `.env` нужно сохранять при использовании существующих томов. Повторная генерация паролей без изменения учётных данных в сохранённой БД может нарушить подключение приложений.

Compose использует имя проекта `rk1-desk`. Несколько рабочих копий с этим именем обращаются к одному набору ресурсов Docker. Для отдельного окружения требуется согласованное изменение имени проекта, сетей и опубликованного порта.

## Состояние и журналы

```bash
docker compose ps --all
docker compose logs --tail=80 db db-standby api api2 worker
docker compose logs --tail=50 haproxy nats1 nats2 nats3 firewall-api firewall-api2 firewall-worker
python3 scripts/smoke.py --diagnostics-only
```

`/api/live` проверяет HTTP-процесс. `/api/ready` проверяет наличие состояния кеша и таблиц аутентификации в текущей БД и доступность транзакций чтения и записи. Подробная диагностика Redis, БД, JetStream и durable-потребителя находится в `/api/diagnostics` и доступна администратору.

Сценарии функциональных и эксплуатационных проверок используют имя администратора `admin` по умолчанию и запрашивают пароль скрытым вводом. Для другого имени укажите переменную `DESK_ADMIN_USERNAME`. Автоматизированный запуск может передавать пароль через `DESK_ADMIN_PASSWORD` в окружении конкретного процесса. Не добавляйте пароль в аргументы команд, журналы или репозиторий.

## Сборка образов

```bash
docker compose build
```

Команда пересобирает образы и сама по себе не переключает роли БД. Обычный запуск через `scripts/start.sh` допустим, пока `runtime/db-host` указывает на `db`.

## Работа после переключения БД

После успешного `scripts/db-failover.sh` основным становится `db-standby`. Старый `db` должен оставаться остановленным. Обычный `docker compose up` пытается запустить прежний узел, чей обновлённый entrypoint блокирует запуск. Для возобновления этой топологии используйте специальный сценарий.

```bash
bash scripts/resume-after-failover.sh
```

Скрипт оставляет прежний primary остановленным, проверяет выход standby из recovery, запускает инфраструктуру и возобновляет прикладные контейнеры. После проверки подключений данные продолжают записываться в повышенный standby. В обновлённом Compose-конфиге entrypoint `db` разрешает запуск только при маршруте `db`, что защищает от случайного запуска прежнего primary после переключения. Для применения этой защиты перед сценарием отказа требуется запуск обновлённого `scripts/start.sh`.

При прерывании переключения значение `pending` в `runtime/db-host` блокирует доступ приложения к БД и запуск `db`. Оператор проверяет `docker compose ps --all` и `SELECT pg_is_in_recovery()` на доступных узлах. Если `db` остановлен, а standby всё ещё находится в recovery, проверяет актуальность реплики и, только удостоверившись в остановке старого primary, выполняет `docker compose exec -T -u postgres db-standby pg_ctl -D /var/lib/postgresql/data/standby promote -w`. После подтверждения `pg_is_in_recovery() = f` на `db-standby` устанавливает маршрут `db-standby` и запускает `scripts/resume-after-failover.sh`. Если аварийная остановка не состоялась, `db` остаётся единственным writable-узлом и standby находится в recovery, после проверки ролей можно вернуть маршрут `db`. При неопределённом состоянии сохраняйте `pending` до выяснения роли обоих узлов. Не переключайте маршрут и не запускайте два writable-узла одновременно.

## Резервное копирование

```bash
bash scripts/backup-restore.sh
```

Создаётся контрольная заявка, дожидается подтверждённая обработка её события, сохраняется дамп текущей основной БД в формате `pg_dump -Fc` и его SHA-256. Восстановление производится в отдельную проверочную БД с остановкой при любой ошибке. Проверяются точные значения контрольных данных, количества строк, SHA-256 данных всех таблиц и состояния последовательностей. Файл остаётся в `backups/`, результаты проверки — в `evidence/t03/`. Проверочная БД сохраняется до отдельного решения владельца о её очистке.

Копии на том же хосте не защищают от потери хоста. Для эксплуатации нужны независимое место хранения, политика сроков хранения и регулярные проверки восстановления. Автоматическое расписание копирования в проекте не настроено.

## Возвращение исходной топологии с сохранением данных

После повышения `db-standby` в кластере остался один актуальный writable-узел. Для учебного стенда предусмотрено плановое переключение с перерывом. Сделайте логическую копию текущего `desk`, восстановите её в новый том `db-data` и заново клонируйте standby в новый том. Оба старых тома и тома NATS сохраняются. Выполняйте операцию только на выделенном локальном стенде, в окне обслуживания и после согласования с владельцем. Все команды ниже предназначены для Bash из корня проекта.

1. На работающем `db-standby` выполните `bash scripts/backup-restore.sh` и убедитесь в статусе `pass` в свежем JSON. Проверьте `/api/diagnostics`. Дождитесь `pending_events = 0`, `consumer.pending = 0`, `consumer.ack_pending = 0`. Остановите frontend, API, worker и связанные с ними firewall-контейнеры. Убедитесь, что все события обработаны, и сохраните окончательный снимок данных и дамп текущей БД. Если запрос покажет ненулевой остаток, сначала возобновите приложения на `db-standby` и разберите очередь.

   ```bash
   docker compose stop haproxy frontend api api2 worker firewall-api firewall-api2 firewall-worker
   docker compose exec -T db-standby psql -XAt -U postgres -d desk -c \
     'SELECT count(*) FROM outbox o LEFT JOIN processed_events p ON p.event_id=o.id WHERE o.published_at IS NULL OR p.event_id IS NULL;'
   ```

   Продолжайте только при результате `0`. Выполняйте следующие команды в одной Bash-сессии с `set -euo pipefail`.

   ```bash
   stamp="$(date -u +%Y%m%dT%H%M%SZ)_$RANDOM"
   dump="backups/before_rejoin_${stamp}.dump"
   before="evidence/t03/rejoin_${stamp}_before.json"
   after="evidence/t03/rejoin_${stamp}_after.json"
   mkdir -p evidence/t03 backups
   docker compose exec -T db-standby psql -XAtq -U postgres -d desk \
     -v ON_ERROR_STOP=1 < db/verify-data.sql > "$before"
   test -s "$before"
   docker compose exec -T db-standby pg_dump -U postgres -d desk -Fc > "$dump"
   test -s "$dump"
   docker compose exec -T db-standby pg_restore --list < "$dump" > "backups/rejoin_${stamp}.toc"
   sha256sum "$dump" > "backups/rejoin_${stamp}.sha256"
   ```

2. Оставьте приложения остановленными, остановите оба узла БД, установите маршрут `pending`. Сформируйте локальный `compose.override.yaml`, который Compose будет автоматически применять при последующих запусках. Если такой файл уже существует, сохраните его отдельной копией. Для ранее настроенных пользовательских переопределений добавьте в существующий файл только показанные переопределения томов, сохранив остальную конфигурацию. Имена новых томов должны быть уникальными. Брокер и Redis остаются работающими.

   ```bash
   docker compose stop db db-standby
   printf 'pending\n' > runtime/db-host
   if [[ -f compose.override.yaml ]]; then
     cp -p compose.override.yaml "backups/compose_override_${stamp}.yaml"
   fi
   ```

   При отсутствии пользовательских переопределений (в том числе для замены предыдущего файла, созданного по этой процедуре) создайте следующий файл.

   ```bash
   cat > compose.override.yaml <<EOF
   services:
     db:
       volumes:
         - rejoin-db-$stamp:/var/lib/postgresql/data
     db-standby:
       volumes:
         - rejoin-standby-$stamp:/var/lib/postgresql/data
   volumes:
     rejoin-db-$stamp:
     rejoin-standby-$stamp:
   EOF
   docker compose config --quiet
   docker compose config --format json | python3 -c 'import json,sys; c=json.load(sys.stdin); [print(s, v["source"]) for s in ("db","db-standby") for v in c["services"][s]["volumes"] if v["target"]=="/var/lib/postgresql/data"]'
   ```

   Убедитесь, что применились два новых тома `rejoin-*` с текущей меткой времени. При нестандартном `COMPOSE_FILE` проверьте, что этот override включён в конфигурацию. Создайте контейнеры БД с новыми томами до разрешения запуска `db`.

   ```bash
   docker compose create --force-recreate db db-standby
   printf 'db\n' > runtime/db-host
   docker compose up -d --no-deps --wait --wait-timeout 120 db
   ```

3. Проверьте, что в новом `desk` отсутствуют заявки, затем восстановите дамп в эту свежую БД. Команда `--clean` допустима здесь только для вновь созданной БД. Сравните результаты проверки данных и последовательностей с сохранённым снимком.

   ```bash
   test "$(docker compose exec -T db psql -XAt -U postgres -d desk -c 'SELECT (SELECT count(*) FROM tickets)+(SELECT count(*) FROM outbox)+(SELECT count(*) FROM processed_events)+(SELECT count(*) FROM notifications)')" = 0
   docker compose exec -T db pg_restore -U postgres -d desk \
     --clean --if-exists --single-transaction --exit-on-error < "$dump"
   docker compose exec -T db psql -XAtq -U postgres -d desk \
     -v ON_ERROR_STOP=1 < db/verify-data.sql > "$after"
   diff -u "$before" "$after"
   ```

4. При совпадении снимков запустите обычный сценарий. Новый `db-standby` получит физическую копию восстановленного primary посредством `pg_basebackup`. Проверьте роли, репликацию и работу приложения.

   ```bash
   bash scripts/start.sh
   docker compose exec -T db psql -XAt -U postgres -d desk -c \
     'SELECT pg_is_in_recovery(); SELECT application_name,state,sync_state FROM pg_stat_replication;'
   docker compose exec -T db-standby psql -XAt -U postgres -d desk -c \
     'SELECT pg_is_in_recovery();'
   python3 scripts/schema_smoke.py
   sleep 65
   python3 scripts/smoke.py --verify-storage
   ```

   Ожидаются `f` и строка `standby1|streaming|async` на `db`, `t` на `db-standby`, успешное сравнение схемы с `db/schema.sql` и успешный функциональный прогон. Сохраните отчёт `evidence/t09/schema-*.json` для восстановленного primary, локальный `compose.override.yaml` для следующих запусков и копии отчётов. Старые тома сохраняйте до отдельного решения владельца.

   Фактический контроль 19 декабря 2026 г. завершён в `evidence/t09/database-rejoin-afe4e94a0b63.json` и `post-rejoin-completion-f79f4aa1cf72.json`. В выделенном локальном стенде новые тома `rejoin-db-afe4e94a0b63` и `rejoin-standby-afe4e94a0b63` используются через сохранённый `compose.override.yaml`. Оба прежних тома сохранены. Из-за отсутствия локальных базовых образов при возврате резервирования использованы уже доступные образы без скачивания. Совпадение контрольных снимков, схема, работоспособность после восстановления и потоковая репликация подтверждены; новая полная сборка остаётся отдельной открытой проверкой.

При ошибке до возобновления записи приложениями остановите новые контейнеры БД, сохраняйте маршрут `pending`, верните прежнее переопределение томов (или переместите созданный override в `backups/`, если прежде его не было). Пересоздайте остановленные контейнеры с прежними томами, установите маршрут `db-standby`, проверьте роли при запуске `scripts/resume-after-failover.sh`. После появления новых записей в восстановленном кластере возврат на старые тома требует отдельного согласованного переноса новых данных.

## Сброс окружения

```bash
bash scripts/reset-demo.sh --discard-demo-data
```

Команда сохраняет текущую БД в `backups/`, удаляет контейнерные тома этого Compose-проекта и развёртывает исходную пустую топологию. Заявки, сообщения, история метрик Prometheus, локальная БД Grafana, журналы и алерты Elasticsearch, очередь Logstash и данные Kibana в работающем окружении будут удалены. После восстановления с override список объявленных томов может включать прежние тома БД. Выполнение сброса требует отдельного решения владельца о допустимости удаления этих данных. Файл резервной копии на хосте сохраняется.

Если создание копии завершается ошибкой, скрипт прекращает работу до удаления томов. Этот сценарий предназначен для полного сброса данных; он не реализует возвращение старого primary как реплики с сохранением текущего кластера.

## Секреты и локальные данные

В Git исключены `.env`, содержимое `runtime/`, `backups/`, `evidence/`, `pki/` и журналы. Пустые `.keep` сохраняют структуру каталогов. Пароли, ключи сертификатов и дампы нельзя публиковать через ручную загрузку файлов.

Для публичного размещения потребуются доверенный CA, пересмотр IP ACL с учётом фактического транспорта, защита секретов и отдельно утверждённая конфигурация сетей.
