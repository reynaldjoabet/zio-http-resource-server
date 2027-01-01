#!/usr/bin/env bash
# Local PostgreSQL 19 drill. Neither instance listens on TCP or uses an existing data directory.
set -euo pipefail
export PATH="${PG_BIN:-/opt/homebrew/opt/postgresql@19/bin}:$PATH"
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d /tmp/rs-pg.XXXXXXXX)
primary="$work/primary"
standby="$work/standby"
cleanup() {
  for dir in "$standby" "$primary"; do
    if [[ -f "$dir/postmaster.pid" ]]; then
      pg_ctl -D "$dir" -m immediate -w stop >/dev/null || return 1
    fi
  done
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
unset PGHOSTADDR PGSERVICE PGSERVICEFILE PGOPTIONS
export PGHOST="$work" PGUSER=owner PGDATABASE=postgres PGCONNECT_TIMEOUT=3
sql() { psql -X -p "$1" -v ON_ERROR_STOP=1 -qAt -c "$2"; }
initdb -D "$primary" -U owner -A trust -E UTF8 >/dev/null
start() {
  pg_ctl -D "$1" -l "$1.log" -w -t 30 -o "-p $2 -c listen_addresses='' -c unix_socket_directories=$work" start >/dev/null
}
start "$primary" 55441
psql -X -p 55441 -v ON_ERROR_STOP=1 -q -f "$root/src/main/resources/db/migration/V1__used_proofs.sql" \
  -f "$root/src/main/resources/db/migration/V2__tune_used_proofs.sql"
pg_basebackup -p 55441 -D "$standby" -X stream -c fast
touch "$standby/standby.signal"
echo "primary_conninfo = 'host=$work port=55441 user=owner application_name=replica'" >>"$standby/postgresql.conf"
start "$standby" 55442
sql 55441 "ALTER SYSTEM SET synchronous_standby_names = 'replica'"
sql 55441 "SELECT pg_reload_conf()" >/dev/null
for _ in $(seq 1 100); do
  if [[ $(sql 55441 "SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync' AND state='streaming'") == 1 ]]; then
    break
  fi
  sleep 0.1
done
[[ $(sql 55441 "SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync' AND state='streaming'") == 1 ]]
insert="INSERT INTO used_proof VALUES (decode(repeat('ab',32),'hex'), now()+interval '120 seconds')
 ON CONFLICT (proof_hash) DO UPDATE SET expires_at=excluded.expires_at
 WHERE used_proof.expires_at <= now() RETURNING 1"
[[ $(sql 55441 "SET synchronous_commit=on; $insert") == 1 ]]
pg_ctl -D "$primary" -m immediate -w stop >/dev/null
pg_ctl -D "$standby" -w -t 30 promote >/dev/null
[[ $(sql 55442 "SELECT pg_is_in_recovery()") == f ]]
replayed=$(sql 55442 "$insert")
[[ -z "$replayed" ]]
[[ $(sql 55442 "SELECT count(*) FROM used_proof WHERE expires_at > now()") == 1 ]]
echo "PASS: the promoted standby rejected the previously acknowledged proof."
