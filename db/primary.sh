#!/bin/sh
set -eu
# The route is also a persistent fence. Fail closed after an interrupted switch.
if [ "$(cat /runtime/db-host)" != db ]; then
    echo 'Primary fenced: only the selected database may start as primary.' >&2
    exit 1
fi
exec docker-entrypoint.sh "$@"
