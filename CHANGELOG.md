# Changelog

## Unreleased

### Deployment changes

- Metrics bind to `127.0.0.1` by default. For cross-pod scraping, configure `METRICS_HOST`
  and restrict ingress to the monitoring workload.
- Production startup rejects `DATABASE_TLS=disabled`. Configure verified PostgreSQL TLS.
  Programmatic database calls require a timeout of at least one millisecond.
- Local builds use `0.1.0-SNAPSHOT` and the `localhost` registry. Set `RELEASE_VERSION` and
  `DOCKER_REGISTRY` explicitly for releases.

### Authentication and availability

- Sensitive routes can use `protectWithFreshCheck` to request a new introspection answer.
  Older calls cannot overwrite that result in the local cache. Implementations of
  `IntrospectionService.check` must accept the new `fresh` argument.
- DPoP validation checks optional `exp` and `nbf` claims and ignores query and fragment
  components when comparing the target URI.
- Requests beyond the waiting limits for introspection or signing key refresh receive 503.
  Set `MAX_CONCURRENT_REQUESTS_PER_CLIENT` to limit concurrent authenticated handlers per server.
