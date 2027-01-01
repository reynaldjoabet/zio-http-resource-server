#!/usr/bin/env bash
# Load test of the packaged server (`sbt stage`) with its production settings and logs, a PostgreSQL that waits for the
# disk, and an authorization server. Each is a process of its own. Everything is in $WORK and is stopped at the end.
#
# Needs wrk, and PostgreSQL 19 from Homebrew or in PG_BIN.
#
#   bench/loadtest/run.sh                              # builds this folder and measures it
#   BUILDS="before=/tmp/a after=/tmp/b" bench/loadtest/run.sh   # compares copies of `stage`, taking turns
#   ROUNDS=3 DURATION=8 RATE=20000 CONNECTIONS=64 bench/loadtest/run.sh
#   PG_OPTIONS="-c wal_sync_method=fsync_writethrough" ...      # macOS: really waits for the disk
#   SCENARIOS="dpop" PROFILE=/tmp/jfr ...              # also records each scenario with Java Flight Recorder
#
#   INSTANCES=2 THREADS=4 SCENARIOS=dpop bench/loadtest/run.sh   # shared PostgreSQL, fixed total concurrency
#   LOG_LEVEL=warn SERVER_OPTIONS="-XX:ActiveProcessorCount=4" SCENARIOS=dpop bench/loadtest/run.sh
#
# Scenarios:
#   health       the HTTP server alone, without our limits, logs and metrics
#   refused      no token: what everything around the checks costs
#   dpop         a valid token and a new proof in each request
#   dpop-memory  the same without the database
#   dpop-uncached  PostgreSQL and one remote introspection per request
#
# wrk and the database share the processor with the server. So compare results of one computer with each other, and
# trust the processor time for each request more than the requests per second.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
WORK=${WORK:-$(mktemp -d)}
ROUNDS=${ROUNDS:-1}
# Keep proof generation within the one-minute lifetime at the default supply.
DURATION=${DURATION:-4}
WARMUP=${WARMUP:-4}
CONNECTIONS=${CONNECTIONS:-64}
THREADS=${THREADS:-2}
TOKENS=${TOKENS:-1000}
# Proof budget per second, including headroom above the throughput target.
RATE=${RATE:-65000}
SCENARIOS=${SCENARIOS:-"health refused dpop dpop-memory"}
PROFILE=${PROFILE:-}
SERVER_OPTIONS=${SERVER_OPTIONS:-}
PG_BIN=${PG_BIN:-/opt/homebrew/opt/postgresql@19/bin}
PG_OPTIONS=${PG_OPTIONS:-}
export PATH="$PG_BIN:$PATH"

INSTANCES=${INSTANCES:-1}
if [[ ! "$INSTANCES" =~ ^[1-9][0-9]*$ || ! "$THREADS" =~ ^[1-9][0-9]*$ || ! "$CONNECTIONS" =~ ^[1-9][0-9]*$ ]] ||
   (( INSTANCES > 16 || THREADS % INSTANCES != 0 || CONNECTIONS < THREADS )); then
  echo "Use 1-16 instances, a multiple of that many threads and at least one connection per thread" >&2
  exit 1
fi
if (( INSTANCES > 1 )); then
  for scenario in $SCENARIOS; do
    [[ "$scenario" == dpop || "$scenario" == dpop-uncached ]] || {
      echo "Multiple instances require PostgreSQL and dpop or dpop-uncached" >&2; exit 1
    }
  done
fi
PORT=18080
PG_PORT=55432
ADDRESS="http://127.0.0.1:$PORT"
RESULTS="$WORK/results.txt"
SERVER_PIDS=()
AUTHORIZATION_PID=""

stop_servers() {
  if (( ${#SERVER_PIDS[@]} )); then
    local pid
    for pid in "${SERVER_PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${SERVER_PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
    SERVER_PIDS=()
  fi
}

cleanup() {
  set +e
  stop_servers
  [[ -n "$AUTHORIZATION_PID" ]] && kill "$AUTHORIZATION_PID" && wait "$AUTHORIZATION_PID"
  [[ -f "$WORK/pg/postmaster.pid" ]] && pg_ctl -D "$WORK/pg" -m fast stop
} >/dev/null 2>&1
trap cleanup EXIT
trap 'exit 143' INT TERM HUP

(cd "$ROOT" && sbt --client "stage; bench/stage") >"$WORK/build.log" 2>&1 || { tail -30 "$WORK/build.log" >&2; exit 1; }
STAGE=$(ls -d "$ROOT"/target/out/jvm/scala-*/zio-http-resource-server/universal/stage)
BENCH=$(ls -d "$ROOT"/target/out/jvm/scala-*/zio-http-resource-server-bench/universal/stage)
BUILDS=${BUILDS:-"current=$STAGE"}

java -cp "$BENCH/lib/*" bench.LoadTestAuthorizationServer "$WORK" >"$WORK/authorization.log" 2>&1 &
AUTHORIZATION_PID=$!

initdb -D "$WORK/pg" -U owner -A trust -E UTF8 --no-sync >/dev/null
pg_ctl -D "$WORK/pg" -l "$WORK/pg.log" -w \
  -o "-p $PG_PORT -c listen_addresses=127.0.0.1 -c unix_socket_directories='' $PG_OPTIONS" start >/dev/null
sql() { psql -h 127.0.0.1 -p "$PG_PORT" -U owner -d postgres -v ON_ERROR_STOP=1 -qAt "$@"; }
sql -c "CREATE ROLE api LOGIN" -f "$ROOT/src/main/resources/db/migration/V1__used_proofs.sql" \
  -f "$ROOT/src/main/resources/db/migration/V2__tune_used_proofs.sql" \
  -c "GRANT SELECT, INSERT, UPDATE, DELETE ON used_proof TO api"

for _ in $(seq 60); do [[ -f "$WORK/server.env" ]] && break; sleep 0.5; done
[[ -f "$WORK/server.env" ]] || { cat "$WORK/authorization.log" >&2; exit 1; }
NONCE_KEY=$(openssl rand -base64 32)

start_server() { # build folder, proof store, cache seconds, instance index
  local port=$((PORT + $4)) log="$WORK/server-$4.log"
  # shellcheck disable=SC2086
  (
    set -a
    # shellcheck disable=SC1091
    source "$WORK/server.env"
    HOST=127.0.0.1 PORT=$port METRICS_HOST=127.0.0.1 METRICS_PORT=$((19464 + $4)) PUBLIC_URL=https://api.example/v1
    ISSUER=https://as.example AUDIENCE=https://api.example CLIENT_ID=api DPOP_NONCE_KEY=$NONCE_KEY
    ENVIRONMENT=development PROOF_STORE=$2 SHUTDOWN_DRAIN_SECONDS=0 INTROSPECTION_CACHE_SECONDS=$3
    DATABASE_HOST=127.0.0.1 DATABASE_PORT=$PG_PORT DATABASE_NAME=postgres DATABASE_USER=api
    DATABASE_PASSWORD=unused DATABASE_TLS=disabled
    exec java -Xms2g -Xmx2g --enable-native-access=ALL-UNNAMED --sun-misc-unsafe-memory-access=allow \
      -XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints \
      -Djavax.net.ssl.trustStore="$WORK/trust.p12" -Djavax.net.ssl.trustStorePassword=changeit \
      $SERVER_OPTIONS -cp "$1/lib/*" resourceserver.Main
  ) >"$log" 2>&1 &
  SERVER_PIDS+=("$!")
  for _ in $(seq 60); do
    kill -0 "${SERVER_PIDS[$4]}" 2>/dev/null || break
    curl -fs "http://127.0.0.1:$port/health/ready" >/dev/null 2>&1 && return
    sleep 0.5
  done
  tail -20 "$log" >&2
  exit 1
}

# Processor time in seconds, from [[dd-]hh:]mm:ss.cc
seconds() { awk '{ n = split($1, part, /[-:]/); s = 0; for (i = 1; i <= n; i++) s = s * (i == 2 && n == 4 ? 24 : 60) + part[i]; sum += s } END { print sum + 0 }'; }
server_time() { local IFS=,; ps -o time= -p "${SERVER_PIDS[*]}" | seconds; }
# Also of the processes that have ended, such as those of an earlier server, so only a difference means something
database_time() { ps -Ao time=,command= | grep -E "[p]ostgres(:|.* -D $WORK)" | seconds; }

prepare() { # scenario, seconds
  if [[ "$1" == dpop* ]]; then
    java -cp "$BENCH/lib/*" bench.MintLoadProofs "$WORK" "$ADDRESS" "$TOKENS" "$((RATE * $2))" >&2
  fi
}

load() { # scenario, seconds
  case "$1" in
    health) wrk -t"$THREADS" -c"$CONNECTIONS" -d"$2" --latency "$ADDRESS/health/live" ;;
    refused) wrk -t"$THREADS" -c"$CONNECTIONS" -d"$2" --latency "$ADDRESS/me" ;;
    dpop|dpop-memory|dpop-uncached)
      RS_INSTANCES="$INSTANCES" RS_BASE_PORT="$PORT" wrk -t"$THREADS" -c"$CONNECTIONS" -d"$2" --latency -s "$HERE/dpop.lua" "$ADDRESS" -- "$WORK" "$THREADS"
      ;;
    *) echo "Unknown scenario: $1" >&2; exit 1 ;;
  esac
}
before_load() { server_time >"$WORK/server-time"; database_time >"$WORK/database-time"; }

measure() { # round, name of the build, scenario
  prepare "$3" "$WARMUP"
  load "$3" "$WARMUP" >"$WORK/warmup.txt"
  if [[ "$3" == dpop* ]] && ! awk '
    /requests in/ { total = $1 }
    /Authenticated:/ { ok = $2; exhausted = $3 }
    END { exit !(total > 0 && ok == total && !exhausted) }
  ' "$WORK/warmup.txt"; then
    echo "Invalid authenticated warmup. Check proof supply and response counts." >&2
    exit 1
  fi
  # Do not profile the server sitting idle while the client signs the next batch.
  prepare "$3" "$DURATION"
  local pid
  if [[ -n "$PROFILE" ]]; then
    for pid in "${SERVER_PIDS[@]}"; do
      jcmd "$pid" JFR.start name=load settings=profile >/dev/null
    done
  fi
  local i stats="$WORK/$2-$3-$1-postgres.txt"
  sql -P tuples_only=off -f "$ROOT/deploy/replay-health.sql" >"$stats"
  before_load
  load "$3" "$DURATION" >"$WORK/wrk.txt"
  local server database
  server=$(server_time) database=$(database_time)
  sql -P tuples_only=off -f "$ROOT/deploy/replay-health.sql" >>"$stats"
  for ((i=0; i<INSTANCES; i++)); do
    curl -fsS --max-time 5 "http://127.0.0.1:$((19464 + i))/metrics" >"$WORK/$2-$3-$1-$i.prom"
  done
  if [[ -n "$PROFILE" ]]; then
    mkdir -p "$PROFILE"
    for pid in "${SERVER_PIDS[@]}"; do
      jcmd "$pid" JFR.dump name=load filename="$PROFILE/$2-$3-$1-$pid.jfr" >/dev/null
      jcmd "$pid" JFR.stop name=load >/dev/null
    done
  fi
  awk -v round="$1" -v build="$2" -v scenario="$3" \
    -v server="$server" -v server_before="$(cat "$WORK/server-time")" \
    -v database="$database" -v database_before="$(cat "$WORK/database-time")" '
    /requests in/ { requests = $1 }
    /Requests\/sec/ { rate = $2 }
    /Authenticated:/ { ok = $2; exhausted = $3; p95 = $4 }
    $1 == "50%" { median = $2 }
    $1 == "99%" { p99 = $2 }
    /Non-2xx/ { refused = $NF }
    /Socket errors/ { errors = " " $0 }
    END {
      if (!requests || !rate || errors || (scenario ~ /^dpop/ && (ok != requests || exhausted || refused)) ||
          (scenario == "health" && refused) || (scenario == "refused" && refused != requests)) {
        print "Invalid run: " scenario ", requests=" requests ", authenticated=" ok ", proof exhaustion=" exhausted ", non-2xx=" refused errors > "/dev/stderr"
        exit 1
      }
      printf "%-5s %-10s %-12s %9.0f %9s %9s %9s %9s %9.0f %9.0f %9d\n", round, build, scenario, rate,
        (scenario ~ /^dpop/ ? sprintf("%.0f", rate * ok / requests) : "-"), median, (p95 ? p95 : "-"), p99,
        (server - server_before) * 1e6 / requests, (database - database_before) * 1e6 / requests, refused
    }' "$WORK/wrk.txt" | tee -a "$RESULTS"
}

printf '%-5s %-10s %-12s %9s %9s %9s %9s %9s %9s %9s %9s\n' round build scenario req/s HTTP200/s median p95-us 99% server-us db-us not-2xx | tee "$RESULTS"
for round in $(seq "$ROUNDS"); do
  # The other way round in every second round, so that no build always comes first
  build_order=$BUILDS
  ((round % 2 == 0)) && build_order=$(tr ' ' '\n' <<<"$BUILDS" | tail -r 2>/dev/null || tr ' ' '\n' <<<"$BUILDS" | tac)
  for build in $build_order; do
    active_config=""
    for scenario in $SCENARIOS; do
      required_proof_store=postgres
      cache_seconds=10
      [[ "$scenario" == dpop-uncached ]] && cache_seconds=0
      [[ "$scenario" == dpop-memory ]] && required_proof_store=memory
      if [[ "$active_config" != "$required_proof_store-$cache_seconds" ]]; then
        stop_servers
        for ((i=0; i<INSTANCES; i++)); do
          start_server "${build#*=}" "$required_proof_store" "$cache_seconds" "$i"
        done
        active_config="$required_proof_store-$cache_seconds"
      fi
      measure "$round" "${build%%=*}" "$scenario"
    done
    stop_servers
    sql -c "TRUNCATE used_proof"
  done
done
grep -hoE '"(ERROR|WARN)[^}]*' "$WORK"/server-*.log | sort | uniq -c | sort -rn | head -5 >&2 || true
echo "Results: $RESULTS" >&2
