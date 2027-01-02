# Operating the resource server

## Before rollout

- Replace image digests and check labels against [both network policies](../deploy/network-policy.yml).
  Verify DNS, PostgreSQL and the issuer's JWKS and introspection endpoints from the workload.
  The migration job needs only DNS and PostgreSQL. Include any additional egress required by
  your own application. Policies are additive, and enforcement depends on the cluster network.
- Ensure the ingress supplies TLS and protects traffic to pods. Keep health probes and metrics
  internal. HAProxy warns about equivalent path encodings in the example's health filters.
  At a public edge, allow only the application's intended routes, including metadata, and
  check path handling end to end. The filters alone are insufficient as an access boundary.
- Let the proxy retry only what was not sent, such as a failed connection. That is the default of
  HAProxy. Nginx can also send a GET again, but not a POST. Do not turn on more retries: a proof
  that was already accepted is refused the second time. A client retry requires a new DPoP proof. For mutations, use a stable
  operation identifier and enforce idempotency even when a response is lost.
- Set the proxy response timeout above the longest route timeout. Use Nginx 1.25.1 or later
  for the standalone HTTP/2 directive in the sample.
- Budget database connections before raising the HPA maximum. Six pods plus one surge pod
  with eight connections each can use 56 connections. Allow additional capacity for draining
  pods, jobs, other applications, monitoring and recovery. Verify the actual peak during rollout.
  CPU scaling cannot fix a saturated database.

## What to measure

Import [the dashboard](../deploy/grafana.json), select Prometheus and set the scrape job.
Load [the alert rules](../deploy/prometheus-rules.yml) with the same job name. Scrape each pod
separately. Treat the supplied thresholds as initial values.

A starting availability objective is 99.95% over 30 days for eligible requests. Count timeouts
and overload responses as failures. Exclude expected client errors and nonce challenges.
Measure at the edge as well as in the server so requests that never reach a handler count.
Track authenticated throughput and p99 separately for cached and fresh introspection.

| Observation | Next check |
| --- | --- |
| Replay queue p99 rises | Compare successful batch latency and batch sizes. Check database lock waits, WAL and disk latency before adding writers. |
| Pool utilization rises | Compare active connections, the configured maximum and dependency latency. Check the fleet-wide connection budget. |
| Dependency calls fail | Identify the dependency and check its own health and the logs. Requests that need it get 503 until it answers. |
| Cleanup keeps exhausting its budget | Compare dead tuples, vacuum history and table and index size over time. Verify the cleanup role and query plan. |
| Response buffer fills | Check slow readers and large payloads before raising the memory limit. |

Run [replay-health.sql](../deploy/replay-health.sql) in the application database using a
monitoring role. PostgreSQL statistics can lag. WAL totals cover the whole cluster and can
reset. An empty replication result does not establish failover safety.

## Tuning for the most requests per second

Used proofs are written together, up to 2,000 in one statement, and a batch can't be larger than the requests being
worked on. So `deploy/deployment.yml` sets `MAX_CONCURRENT_REQUESTS` to 5000 for bursts. Lower it when answers get
slow or memory runs short.

Each server writes one batch after the other. More at the same moment make this part faster, but not the whole server.
Measured on one Mac (8 processors) that also ran the clients, other programs and PostgreSQL 19, so compare the rows
with each other. The whole server had 64 connections and two runs of each, taking turns:

| Batches at the same moment | Proofs per second, only writing them, 1,000 callers | Requests per second, whole server |
| --- | --- | --- |
| 1 | 64,000 | 7,900 and 7,500 |
| 2 | 106,000 | 7,200 and 8,600 |
| 4 | 150,000 | 8,300 and 7,100 |

So writing used proofs is not what limits one server here. To answer more requests, add processors or pods first.

## Local verification

Run from the repository root with PostgreSQL 19 in `PG_BIN`. The load test also needs wrk,
sbt and Java. It creates a local database, test issuer and temporary credentials. Keep the
work directory private and discard it after collecting the results.

```sh
bash bench/loadtest/replay-failover.sh
INSTANCES=2 THREADS=4 CONNECTIONS=64 SCENARIOS=dpop bash bench/loadtest/run.sh
```

The load test saves before/after PostgreSQL samples in `*-postgres.txt` and a Prometheus
snapshot per server in `*.prom` next to the results. Each snapshot includes warmup and any
earlier scenarios in the same process. Compare builds with equal concurrency and hardware.
The local harness pre-generates proofs. For sustained tests use a separate generator that
refreshes nonces and signs fresh proofs continuously. Run through the ingress long enough to
observe cleanup, vacuum and replication under steady load.

## Database failover

The local drill starts a primary and a synchronous standby on private Unix sockets, commits
one synthetic proof, stops the primary and promotes the standby. It checks that the same
unexpired key cannot be inserted again. This verifies database behavior only.

In staging, confirm synchronous replication and fencing, then repeat through the real database
endpoint with two application replicas. Check that previously accepted proofs stay rejected
after promotion and that new proofs work. Confirm temporary failures produce 503. Record the
recovery time and verify there is only one writable primary. If recovery loses acknowledged
writes, keep protected traffic closed until every potentially forgotten proof has expired,
including allowed clock skew. Never switch to independent memory stores during an outage.
