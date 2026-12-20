#!/bin/sh
set -eu
psql -X -v ON_ERROR_STOP=1 -U postgres -d desk <<'SQL'
\getenv monitor_password MONITOR_PASSWORD
BEGIN;
SELECT 'CREATE ROLE desk_monitor LOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'desk_monitor') \gexec
ALTER ROLE desk_monitor PASSWORD :'monitor_password';
GRANT pg_read_all_stats TO desk_monitor;
GRANT CONNECT ON DATABASE desk TO desk_monitor;
ALTER ROLE desk_monitor SET default_transaction_read_only TO on;
COMMIT;
SQL
