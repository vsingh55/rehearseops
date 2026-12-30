#!/usr/bin/env bash
set -euo pipefail

: "${RESTORE_FILE:?RESTORE_FILE must be set by RehearseOps}"

export PGDATA=/var/lib/postgresql/data
export POSTGRES_USER=demo
export POSTGRES_DB=demo

mkdir -p /var/run/postgresql "${PGDATA}"
chown -R postgres:postgres /var/run/postgresql "${PGDATA}"

if [[ ! -s "${PGDATA}/PG_VERSION" ]]; then
  su - postgres -c "/usr/lib/postgresql/16/bin/initdb -D '${PGDATA}' --username='${POSTGRES_USER}' --auth=trust" >/dev/null
fi

su - postgres -c "/usr/lib/postgresql/16/bin/pg_ctl -D '${PGDATA}' -o \"-c listen_addresses='*'\" -l /tmp/postgres-dr.log start" >/dev/null

for _ in $(seq 1 30); do
  if pg_isready -h 127.0.0.1 -U "${POSTGRES_USER}" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

if ! psql -h 127.0.0.1 -U "${POSTGRES_USER}" -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='${POSTGRES_DB}'" | grep -q 1; then
  createdb -h 127.0.0.1 -U "${POSTGRES_USER}" "${POSTGRES_DB}"
fi

psql -h 127.0.0.1 -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" -v ON_ERROR_STOP=1 -f "${RESTORE_FILE}" >/dev/null
