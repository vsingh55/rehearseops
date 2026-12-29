#!/usr/bin/env bash
set -euo pipefail

export PGDATA=/var/lib/postgresql/data
export POSTGRES_USER=demo
export POSTGRES_DB=demo
export POSTGRES_HOST_AUTH_METHOD=trust

mkdir -p /var/run/postgresql
chown postgres:postgres /var/run/postgresql

if [[ ! -s "${PGDATA}/PG_VERSION" ]]; then
  mkdir -p "${PGDATA}"
  chown -R postgres:postgres "${PGDATA}"
  su - postgres -c "/usr/lib/postgresql/16/bin/initdb -D '${PGDATA}' --username='${POSTGRES_USER}' --auth=trust"
fi

# Bind Postgres on loopback + local interface so Virtax probes and airgap tests work cleanly
su - postgres -c "/usr/lib/postgresql/16/bin/pg_ctl -D '${PGDATA}' -o \"-c listen_addresses='*'\" -l /tmp/postgres.log start"

for _ in $(seq 1 30); do
  if pg_isready -h 127.0.0.1 -U "${POSTGRES_USER}" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

# Create database & seed 10,000 rows once
if ! psql -h 127.0.0.1 -U "${POSTGRES_USER}" -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='${POSTGRES_DB}'" | grep -q 1; then
  createdb -h 127.0.0.1 -U "${POSTGRES_USER}" "${POSTGRES_DB}"
fi

if ! psql -h 127.0.0.1 -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" -tAc "SELECT to_regclass('public.items')" | grep -q items; then
  psql -h 127.0.0.1 -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" -v ON_ERROR_STOP=1 -f /app/init.sql
fi

exec python3 /app/app.py
