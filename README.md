# zio-http-resource-server

An API on zio-http that only accepts access tokens bound to the sender's key with DPoP. It follows
the rules for resource servers of the
[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html).

## What a request has to pass

1. One `Authorization: DPoP` header. A bearer token is refused, and a token in the URL is ignored.
2. A valid access token (RFC 9068): type, algorithm, signature, issuer, audience and time.
3. One DPoP proof (RFC 9449) by the key the token is bound to, for this method, address and token.
4. A nonce of this server in the proof. A client without one gets it with the first refusal.
5. The authorization server says that the token was not revoked (RFC 7662).
6. The proof was not used before, on any server.
7. The token has the scope of the route.

If the keys, the authorization server or the database cannot be reached, requests are refused with 503.

## Adding a route

```scala
val routes: ApiRoutes = authMiddleware.protect(Scope(ScopeToken("accounts:read")))(Routes(
  Method.GET / "accounts" -> handler { (_: Request) =>
    ZIO.serviceWith[AccessTokenClaims](claims => Response.text(claims.sub))
  }
))
```

The server only takes `ApiRoutes`, so a route without `protect` does not compile. For one that needs no
token, write `ApiRoutes.public(Routes(...))` and say why.

`protect` checks who sends the request and the scope. Whether an account belongs to that user is for the
route to check, and so is what `authorization_details` in the token allows, if your authorization server
uses it.

`ProfileRoutes` (`GET /me`) is a complete example. A new feature gets a folder with its name in each
package that it needs, such as `http/accounts` for its routes, `service/accounts` and
`model/accounts`. Add its routes and scopes in `ResourceServer`.

## Where things are

Everything is in the package `resourceserver`. The first folder says what a class does, and the one
inside it what it is about, such as `config/dpop`, `service/dpop` and `repository/dpop`.

| Package | What is in it | Uses |
|---|---|---|
| `resourceserver` | `Main`, and `ResourceServer`, which puts the parts together | all |
| `http` | `middleware` (`AuthMiddleware` and the limits), `error` (`ApiError` turns every error into its answer), the routes of the server itself (`health`, `metadata`, `metrics`), and those of the features (`profile`) | `service` |
| `service` | The decisions. `RequestVerifier` says whether a request may use the API | `repository`, `client` |
| `repository` | The used proofs and the signing keys, stored or kept in memory | `client`, `infra` |
| `client` | Calls to the authorization server | `infra` |
| `infra` | HTTP client, database connection, retries, logging, timing of calls | `config` |
| `config` | `ServerConfig`: all settings, read and checked at startup. `SettingReader` reads one | `model` |
| `model` | The values, documents and errors: those that the RFCs define and our own, without any effects | |

A package can also use what is below it in the table, but never what is above it.

A type in `model` is in the folder of the topic that uses it, such as `model/token`. `model/jose` has
what access tokens, DPoP proofs and client assertions share, because all three are signed JWTs. Only
what several topics use, or the server itself, is directly in `model`.

A new setting goes in the folder of its part in `config`, and in `ServerConfig`.

Each service and repository is a trait. When its implementation has nothing special to say, as for the
services, it is a private `Live` class in the companion of the trait, next to its `layer`:
`DpopNonceService.layer`. When the name says something, such as where the data is, it is a class of
its own with its own `layer`: `PostgresUsedProofRepository`, `RemoteSigningKeyRepository`.
`ResourceServer` provides the layers.

## Settings

All of them are environment variables. The server checks them all before it listens, reports every
mistake by name, and stops with status 1.

| Name | Default | Meaning |
|---|---|---|
| `PUBLIC_URL` | | The https address that clients use, without a slash at the end |
| `ISSUER` | | The authorization server, exactly as in the `iss` of its tokens |
| `AUDIENCE` | | The name of this API in the `aud` of the tokens |
| `JWKS_URI` | | Its public keys |
| `INTROSPECTION_URI` | | Its introspection endpoint |
| `INTROSPECTION_CACHE_SECONDS` | `10` | How late a revocation can take effect, 0 to 60 |
| `CLIENT_ID` | | The name of this API at the authorization server |
| `CLIENT_PRIVATE_KEY` | | A private JWK: EC on P-256, or RSA of at least 2048 bits. Register the public key there, for `private_key_jwt` |
| `DPOP_NONCE_KEY` | | `openssl rand -base64 32`. The same on every server |
| `DPOP_NONCE_PREVIOUS_KEY` | none | A second key that is accepted, for changing the first |
| `DATABASE_HOST`, `_NAME`, `_USER`, `_PASSWORD` | | PostgreSQL, for the used proofs |
| `DATABASE_PORT` | `5432` | |
| `DATABASE_TLS` | `verified` | Or `disabled`, for a database on the same machine |
| `DATABASE_POOL_SIZE` | `8` | Connections of each server. Not measured |
| `HOST`, `PORT` | `0.0.0.0`, `8080` | Where the server listens |
| `METRICS_HOST`, `METRICS_PORT` | `0.0.0.0`, `9464` | Where Prometheus reads the metrics. The port must differ from `PORT` |
| `MAX_CONCURRENT_REQUESTS` | `200` | One more gets 503. Not measured |
| `SHUTDOWN_DRAIN_SECONDS` | `5` | How long it still answers after `/health/ready` turns 503 |
| `ENVIRONMENT` | `production` | `development` allows `PROOF_STORE=memory` |
| `PROOF_STORE` | `postgres` | `memory` needs no database, but is only safe with a single server that never restarts |

Changing the nonce key takes three deployments: the new key as the previous one, then the two swapped,
then the old one removed.

## Deploying

- The server speaks plain HTTP, so put a proxy that ends TLS in front of it, and let nothing else
  reach it. The proxy must pass the `Authorization`, `DPoP`, `DPoP-Nonce` and `WWW-Authenticate`
  headers on, and must not log the first two.
- If `PUBLIC_URL` has a path, the proxy removes it from requests. It also sends
  `/.well-known/oauth-protected-resource<path>` here unchanged.
- Run `src/main/resources/db/migration` with the user that owns the tables, before the new version
  starts. The user of the server itself needs `SELECT`, `INSERT`, `UPDATE` and `DELETE` on
  `used_proof`, and the server does not start without them.
- The certificates of the authorization server and the database must be trusted by the JVM. For a
  private authority, use `-Djavax.net.ssl.trustStore`.
- ES256 and PS256 signatures are checked by Amazon's native crypto library. Its jar holds the library
  of one platform: that of the computer that builds, or in the image that of the image's processor. The
  library is unpacked into the temporary folder, which must be writable.
  If it cannot be loaded, the server logs a warning and uses Java's own crypto, which is slower. That
  is always so on Alpine, where loading it would end the JVM.
- The image starts Java with `--enable-native-access=ALL-UNNAMED`. Without it, Java 25 logs a warning about that
  library, and a later version will refuse to load it.
- The proxy should also limit how many requests each client can send. The server only limits all
  requests together (`MAX_CONCURRENT_REQUESTS`), so a single client can take every place.
- Every answer except those of `/health` has an `X-Request-Id`, which is `requestId` in the logs. Let
  the proxy set it, and replace what clients send, so that its logs have the same one.
- The used proofs must survive a change of the database server. If its replica is behind when it
  takes over, the last proofs are forgotten, and each could be used once more until it is a minute
  old. Synchronous replication prevents that.
- Keep the clocks of the servers in sync: 10 seconds of difference are allowed.
- With the default drain, a shutdown takes at most 28 seconds. Kubernetes waits 30.

### Image

`Dockerfile` describes the image, and sbt builds it, because sbt has the jars:

```
sbt --client Docker/publishLocal   # for the processor of this computer
sbt --client Docker/publish        # for amd64 and arm64, and sends it to the registry
```

For a release, set `version` and `dockerRepository` in `build.sbt`, log in with `docker login`, and look for known
vulnerabilities before publishing. No workflow does that. The scan fails when a serious one has a fix:

```
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 \
  image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 <image>
sbt --client Docker/publish
docker buildx imagetools inspect <image>   # shows the digest for deploy/image/kustomization.yaml
```

- Build a new image regularly, also when the code is the same: each build adds the newest security updates of Ubuntu.
- `Docker/publish` shows Docker's progress as `[error]`. Only the last line says whether it worked.
- The server runs as user 1001 and cannot change its own files. It also runs with a read-only file system, if `/tmp`
  is writable and may hold programs (`--read-only --tmpfs /tmp:exec`).
- More Java options go in `JDK_JAVA_OPTIONS`. Java takes 60% of the memory limit for its objects, and `-Xmx` there
  replaces that.
- Java has only the modules that the server uses. After adding a library, run the image: the tests use the whole Java
  and do not notice a missing one.

### Kubernetes

`deploy` has everything for a cluster with a shared gateway: [Envoy Gateway](https://gateway.envoyproxy.io),
or [HAProxy Unified Gateway](https://github.com/haproxytech/haproxy-unified-gateway) in `deploy/haproxy`.
Use one of them.

| Folder | What is in it |
|---|---|
| `deploy` | The API and its route, for Envoy: 3 Pods, a limit for each client address, `/health` hidden from outside |
| `deploy/image` | Which version runs. The API and the migrations both use it |
| `deploy/migrations` | A job that brings the tables up to date, with a database user of its own |
| `deploy/database` | `setup.sql` makes the database and its two users |
| `deploy/monitoring` | For the Prometheus Operator: where the metrics are, and alerts |
| `deploy/platform` | The shared Envoy Gateway. Once for each cluster, for all apps |
| `deploy/haproxy` | The same API behind HAProxy, with its own `platform` folder. The rest is shared |

Change these before the first time:

1. The host: `api.example.com` in the `httproute.yaml` of your gateway, and `PUBLIC_URL` and `AUDIENCE` in
   `deploy/base/deployment.yaml`.
2. The addresses of the authorization server and the database in `deploy/base/deployment.yaml`, and that
   of the database in `deploy/migrations/job.yaml` too.
3. The image in `deploy/image/kustomization.yaml`, and the registry in `dockerRepository` of `build.sbt`. See
   [Image](#image). If the registry is private, the Pods need an `imagePullSecret`.
4. `numTrustedHops` in `deploy/platform/clienttraffic.yaml`: how many proxies are in front of Envoy. Too
   high, and clients can choose the address that their limit counts for. HAProxy needs the PROXY protocol
   instead: `deploy/haproxy/platform/values.yaml`.
5. The namespace of your Prometheus, if it is not `monitoring`, in `deploy/base/networkpolicy.yaml`.

Then once, in this order. The gateway also needs the secret `wildcard-example-com` with the TLS
certificate, in the namespace `infra`:

```
kubectl apply -k deploy/platform            # after installing Envoy Gateway, see its kustomization.yaml
psql -h <database> -U postgres -f deploy/database/setup.sql
kubectl apply -f deploy/base/namespace.yaml
kubectl create secret generic resource-server -n resource-server \
  --from-file=client-private-key=<file with the private JWK> \
  --from-literal=dpop-nonce-key="$(openssl rand -base64 32)" \
  --from-literal=database-password=<password of resource_server>
kubectl create secret generic resource-server-migrations -n resource-server \
  --from-literal=database-password=<password of resource_server_owner>
kubectl apply -k deploy/monitoring          # with the Prometheus Operator
```

And for each version, after changing the image:

```
kubectl delete job resource-server-migrations -n resource-server --ignore-not-found
kubectl apply -k deploy/migrations
kubectl wait -n resource-server --for=condition=complete --timeout=5m job/resource-server-migrations
kubectl apply -k deploy
kubectl rollout status -n resource-server deployment/resource-server
```

- With HAProxy, use `deploy/haproxy/platform` and `deploy/haproxy` in these commands. After a change, look
  for `ERROR` and `WARN` in its log: when it refuses a configuration it goes on with the old one, and when a
  namespace is not listed in `platform/hugconf.yaml` it leaves out the limit for each client.
- A changed secret is only read by new Pods: `kubectl rollout restart -n resource-server deployment/resource-server`.
- For a private certificate authority, mount a trust store and name it in `JDK_JAVA_OPTIONS`
  (`-Djavax.net.ssl.trustStore=...`), and for the job in `JAVA_ARGS`.
- Between the gateway and the Pods requests are not encrypted. If others share the cluster's network, turn
  on the encryption of your network plugin or use a service mesh.
- Each Pod opens up to `DATABASE_POOL_SIZE` connections, and `setup.sql` allows 48 together.

## Metrics

Prometheus reads them from `http://<server>:9464/metrics`. That port has no login, so let only
Prometheus reach it: do not publish it, and in Kubernetes use a `NetworkPolicy`. The metrics hold no
tokens, and nothing that a client sent. They can still be read while the server drains.

| Metric | Labels | What it says |
|---|---|---|
| `http_request_duration_seconds` | `route`, `method`, `status` | Requests and how long they took. `_count` is their number. `/health` is not in it, nor what is refused before a route is chosen, such as a body that is too large |
| `http_requests_active` | `route`, `method` | Requests that are worked on now |
| `requests_refused_total` | `error`, `problem` | Why requests were refused, such as `InvalidToken` and `Expired`. `NonceNeeded` is normal: every client starts with it |
| `dependency_call_duration_seconds` | `dependency`, `result` | Calls to `database`, `introspection` and `signing_keys`: `ok`, `failed` or `cancelled` |
| `signing_keys_loaded_timestamp_seconds` | | When the keys of the authorization server were last loaded |
| `database_connections_active`, `_max` | | Use of the connection pool. Only with PostgreSQL |
| `jvm_*`, `process_*` | | Memory, garbage collection, threads and open files |

Alerts to start with are in `deploy/monitoring/prometheusrule.yaml`. Their limits are not measured, so
adjust them to your traffic.

The slowest 1% of the requests of each route:
`histogram_quantile(0.99, sum by (le, route) (rate(http_request_duration_seconds_bucket[5m])))`.

## Development

```
sbt --client test
sbt --client run
sbt --client Docker/publishLocal   # the Docker image
```

The tests need Docker, for PostgreSQL.

GitHub runs them on Java 21 and 25 for every push and pull request to `main`, and every night
(`.github/workflows/ci.yml`). In the branch protection, require the check `CI passed`.

Nothing warns about known vulnerabilities in the libraries: GitHub cannot read an sbt build. The scan of
the [image](#image) finds them, so run it regularly.

`sbt --client "Test/runMain resourceserver.ResourceServerLoadTest"` measures how many requests per
second the whole server answers. It takes about a minute, and is not one of the tests. On an Apple M1
that also ran the client and the database, with 64 connections:

| Signatures checked by | Requests per second | Slowest 1% |
|---|---|---|
| Java | 3,000 to 3,300 | over 41 to 61 ms |
| The native library | 4,100 to 6,400 | over 36 to 82 ms |

The database of this test does not wait for the disk, so a real one is slower.
