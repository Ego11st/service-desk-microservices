#!/bin/sh
set -eu
route=$(cat /runtime/db-host)
case "$route" in db|db-standby|pending) ;; *) echo 'Invalid database route' >&2; exit 1;; esac
if [ ! -s "$PGDATA/PG_VERSION" ]; then
  if [ "$route" != db ] || [ -e "$PGDATA" ]; then
    echo 'Refusing to initialize a standby in this state; inspect the retained data first.' >&2
    exit 1
  fi
  until pg_isready -h db -p 5432; do sleep 2; done
  # Publish a completed base backup only. A partial clone is retained for
  # diagnosis and will never be mistaken for an initialized standby.
  staging=$(mktemp -d "$PGDATA.clone.XXXXXX")
  pg_basebackup --dbname="host=db port=5432 user=replicator application_name=standby1" \
    --pgdata="$staging" --wal-method=stream --write-recovery-conf --no-password --progress
  mv "$staging" "$PGDATA"
fi
if { [ "$route" = db ] && [ ! -f "$PGDATA/standby.signal" ]; } ||
   { [ "$route" = db-standby ] && [ -f "$PGDATA/standby.signal" ]; }; then
  echo 'Standby data role disagrees with the selected database route.' >&2
  exit 1
fi
exec postgres -c hot_standby=on -c wal_level=replica -c max_wal_senders=10 \
  -c wal_keep_size=128MB -c hba_file=/etc/postgresql/pg_hba.conf
