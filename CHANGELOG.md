# Changelog

## Unreleased

- Add `REQUEST_ID_SOURCE` for optional correlation ID fallback or server-generated IDs. Keep
  `X-Request-Id` as the default. Use `RequestIds` to read and explicitly forward the current ID.
  Recompile consumers after the new trailing field on `ServerConfig`.

- Track replay queue delay. Add a Grafana dashboard, alerts, PostgreSQL
  health snapshots and a local synchronous failover drill.
- Restrict sample HTTPS egress to the configured authorization server and isolate the migration
  job. Adapt the network selectors before applying. Reuse connections from nginx to the
  server, and close unused ones before the server does.
- Write up to 2,000 used proofs in one statement (was 500), with 5,000 more waiting (was 1,000). The sample
  deployment sets `MAX_CONCURRENT_REQUESTS` to 5000, because larger batches need more requests at once. The
  server's default stays 200.

### Dependencies and concurrency

- Upgraded ZIO to 2.2.0 (staying on Scala 3.9.0 LTS).
- HTTP requests, introspection and signing key lookups use nonblocking `Semaphore.tryWithPermit`
  permits. Excess requests still receive 503 immediately.
- Switched request logging and metrics exit classification to `Cause#isInterruptedOnly` so defects
  coinciding with cancellation are not misreported as cancelled, and moved HTTP 431 header-size
  rejections ahead of request timeout/disconnect handling.
- `ApiRoutes.mapResponses` changes the answers of protected routes and keeps
  their scopes and time limits.

### Traces

- With `TRACES_URL`, requests are traced with OpenTelemetry, and sent as OTLP over HTTP. It is off by
  default. An image that is not built with our `Dockerfile` needs the Java module `java.net.http`.

### Signature algorithms

- `ACCESS_TOKEN_ALGORITHMS` and `DPOP_ALGORITHMS` limit what tokens and proofs may be signed with. NIST has
  deprecated ES256 and Ed25519, so set both to `PS256` once the authorization server and the clients use it.
  Without them, everything that FAPI 2.0 allows is still accepted.
- `MetadataRoutes` and `SigningKeyClient` have a new parameter for the algorithms.

### Breaking Scala API changes

Recompile clients and update imports, named arguments and pattern matches. In particular,

- Replace `CommonDatabase` with `PostgresDatabase`. The old `attemptConnect` and
  `attemptTransact` are now `connect` and `transact`, returning `Task`. Use `connectOrDie`
  and `transactOrDie` to preserve the old `UIO` behavior.
- Use `HttpClient`, `MicroBatcher`, `ConcurrencyLimiter`, `KeyedConcurrencyLimiter`,
  `LogRateLimiter`, `CacheMetrics`, `DependencyCallMetrics` and `RetrySchedules` from `infra`.
- Update middleware imports to `LargeResponseMiddleware`, `ConcurrencyLimitMiddleware`
  and `ServerLimitsMiddleware`. Use `LargeBodyPolicy` for route-specific body limits.
- Implement `UsedProofRepository.recordIfUnused(replayKey: DpopReplayKey, expiresAt: Instant)`.
  Construct the key with `DpopReplayKey(jkt, jti)`. Only the first use returns `true`.
  The PostgreSQL schema and stored replay hashes are unchanged.
- Update named arguments in `ServerConfig` to `maxConcurrentRequests`,
  `maxConcurrentRequestsPerClient`, `maxUnsentResponseBytes`, `shutdownDrainDuration`
  and `maxProofCleanupBatches`. Deployment environment variables are unchanged by these renames.
- Use `cacheTtl` and `cacheMaxUnits` for introspection, `refreshInterval` and `reloadCooldown`
  for signing keys, and `maxConcurrentWaiters` for both. Each cache unit represents 2 KiB.
- Use `ShutdownConfig.InFlightRequestTimeout` for the shutdown request budget and
  `LogLevelConfig` for bootstrap logging.
- Replace `AccessRequirement.login` and `freshRevocationCheck` with `authentication`
  and `requireFreshIntrospection`. Use `RefusedRequest.claims` for verified token claims.
- Replace `AuthError.Unavailable(String)` with `DependencyUnavailable(AuthDependency)`.
  Update log filters for renamed errors. In particular, the old `Revoked` log value is now
  `Inactive` or `IntrospectionClaimMismatch`. Existing Prometheus labels remain stable.
- Use `ApiError.RouteNotFound` for unmatched routes and `ApiError.NotFound(problem)`
  for missing resources. HTTP status codes and response formats are unchanged.

- Replace `resourceserver.model.Scope` with `OAuthScope`, so that it isn't mistaken for ZIO's `Scope`. The
  `scope` in tokens, settings and answers is unchanged.
- Replace `PositiveDuration` with `NonNegativeDuration`, which says that zero is allowed, and
  `HostName` with `BindHost`. The rules are unchanged.
- Replace `HttpClient.Answer` with `HttpResponse` and `HttpClient.Failure.NoAnswer` with
  `TransportError`. In the failures of `IntrospectionClient` and `SigningKeyClient`, replace
  `Unreachable` with `RequestFailed`, `Refused` with `UnexpectedStatus` and `isTemporary` with
  `isRetryable`.
- Replace `DpopProofError.OtherMethod` and `OtherUri` with `WrongMethod` and `WrongUri`. Update log
  filters on `problem`. The Prometheus labels are still `OtherMethod` and `OtherUri`.
- Use `AccessTokenClaims.decodeTokenClaims` instead of `decodeCustomClaims`.
- Update named arguments: `authentication` instead of `login` in `DpopChallenge` and
  `AuthMiddleware`, `authFailureLog` in `AuthMiddleware`, `concurrencyLimitMiddleware` in
  `ServerLimitsMiddleware.withLimits`, `rejectionError` in `ConcurrencyLimiter` and
  `KeyedConcurrencyLimiter`, and `keyThumbprint` and `certificateThumbprint` in `SenderConstraint`.
- Use `ShutdownConfig.gracefulShutdownTimeout` and `LogLevelConfig.bootstrapLevel` instead of
  `from`, `SettingReader.invalidSetting` and `describeErrors` instead of `refused` and `problems`,
  and the rule `HttpsTextWithoutQuery` instead of `IssuerText`.

### Deployment changes

- Metrics bind to `127.0.0.1` by default. For cross-pod scraping, configure `METRICS_HOST`
  and restrict ingress to the monitoring workload.
- Production startup rejects `DATABASE_TLS=disabled`. Configure verified PostgreSQL TLS.
  Programmatic database calls require a timeout of at least one millisecond.
- Local builds use `0.1.0` and the `localhost` registry. Set `RELEASE_VERSION` and
  `DOCKER_REGISTRY` explicitly for releases.
- Only TLS 1.3 is used: the image no longer calls an authorization server, database or collector over TLS 1.2,
  and both proxy examples refuse clients that use it. Without our image, set `-Djdk.tls.client.protocols=TLSv1.3`.
- `deploy/haproxy.cfg` is an alternative to `deploy/nginx.conf`, with the same rules.

### Authentication and availability

- Sensitive routes can use `protectWithFreshCheck` to request a new introspection answer.
  Older calls cannot overwrite that result in the local cache. Implementations of
  `IntrospectionService.introspect` must accept the new `bypassCache` argument.
- DPoP validation checks optional `exp` and `nbf` claims and ignores query and fragment
  components when comparing the target URI.
- A server whose authorization server sends a JWK Set over the size limit now stops at startup at
  once. Before, it asked again for up to two minutes.
- Requests beyond the waiting limits for introspection or signing key refresh receive 503.
  Set `MAX_CONCURRENT_REQUESTS_PER_CLIENT` to limit concurrent authenticated handlers per server.
