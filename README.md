# zio-http-resource-server

A server on zio-http that only accepts access tokens bound to the sender's key with DPoP. It follows
the rules for resource servers of the
[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html).

It is a library: an application adds its routes and gets the rest. On its own it serves only `GET /me`,
as an example.

## What a request has to pass

1. One `Authorization: DPoP` header. A bearer token is refused, and a token in the URL is ignored.
2. A valid access token (RFC 9068): type, algorithm, signature, issuer, audience and time.
3. One DPoP proof (RFC 9449) by the key the token is bound to, for this method, address and token.
4. A nonce of this server in the proof. A client without one gets it with the first refusal.
5. The authorization server says that the token was not revoked (RFC 7662).
6. The proof was not used before, on any server.
7. The token has the scope of the route, and the user logged in as the route asks, if it does.

A token with `authorization_details` or `act` is refused, also when only the answer of the introspection has
them. They can allow less than the scope, or name somebody who acts for the user, and no route here can check that.

The server loads signing keys before it starts and refreshes them about every five minutes. An unknown key ID
can trigger an extra load at most once every 30 seconds. Only one load runs at a time. Requests for known keys
can continue during a refresh. If refreshes fail, the server uses the last successful set for up to one hour
from the time it was loaded.

A request gets 503 if the server cannot establish which keys to use, check revocation or record the proof.

A timeout does not prove that a database write was rolled back.

See [Message authentication](docs/message-authentication.md) for what DPoP covers and how an
application could also protect the contents of a payment request.

## Using it as a library

Publish it on your computer:

```
sbt --client publishLocal
```

An application on the same computer then needs this in its `build.sbt`, and Scala 3.9 or newer:

```scala
libraryDependencies += "moneystack" %% "zio-http-resource-server" % "0.1.0" % "compile->compile;test->test"
```

- It brings the libraries that it needs. The native crypto library is marked optional in the POM because its jar is
  platform-specific: copy `nativeCrypto` from `project/Dependencies.scala` for fast native ES256/PS256 verification, or
  omit it to fall back automatically to Java's built-in crypto.
- `test->test` adds the test kit: `resourceserver.testkit.TestResourceServer` starts the whole server with the API
  of the application. It reads `src/main/resources/db/migration` of the application: the migrations and `afterMigrate.sql`.
- After every change here, publish again. The version stays the same, and the application finds the new code.
- After a change to the libraries it uses, stop sbt in the application (`sbt --client shutdown`) and delete its `target`
  and `project/target` too. sbt remembers the old list of libraries for a version, also after `clean`.
- Other computers cannot find it, GitHub included, until it is published somewhere that they can reach.

The application is one object:

```scala
object Main extends ResourceServerApp[ServerConfig](ServerConfig.config, identity) {

  def api(
      serverConfig: ServerConfig,
      database: Option[PostgresDatabase]
  ): ZIO[Scope, Throwable, ApiDefinition] =
    ZIO.succeed(ApiDefinition(auth => AccountRoutes(auth).routes))

}
```

- **Routes:** `ApiDefinition` derives `scopes_supported` automatically from every `auth.protect(...)` call (or you can
  still pass an explicit scope list for ordering/extras). `/me` is only there with `ProfileRoutes.api`.
- **Custom token claims & `authorization_details`:** routes can lazily decode additional JWT claims via
  `claims.decodeTokenClaims[A]` and introspection claims via `claims.decodeIntrospectionClaims[A]`. Pass
  `tokenClaimsPolicy = TokenClaimsPolicy(allowAuthorizationDetails = true)` (or `allowAct = true`) in `ApiDefinition.of`
  only when routes enforce those claims. Raw JWT and introspection payloads larger than 8 KiB
  remain available to the current request but bypass their respective caches.
- **Large bodies:** a body can have at most 64 KB. For a route that takes files, give `ApiDefinition` a
  `LargeBodyPolicy(limit, matches)` as its third argument. Everything else keeps the usual limit. A file is in memory as
  a whole, so limit how many can come at once.
- **Database:** `database` is the pool that the used proofs share, with a limit of 2 seconds for each call.
  The used proofs need one connection of it at a time. It is `None` with `PROOF_STORE=memory`. `requireTables` stops the start when a migration is missing.
- **Before the database opens:** override `beforeStart`, which runs before the server looks for its tables.
- **Background work:** start it with `forkScoped`. It stops after the last request and before the database closes.
- **Settings of its own:** give a class with both, and `(ServerConfig.config ++ MyConfig.config).map(...)`. All
  mistakes are then reported at once.
- **Errors:** `ApiError.BadRequest`, `Forbidden`, `NotFound` and `Conflict` have the same JSON as the errors of the
  server.
- **Calls to other systems:** `HttpClient` has `get`, `post`, `postForm`, `put` and `delete`, with a limit for the
  time and for the size of the answer. Build its client with `HttpClient.verifying`, which checks certificates.
  It calls any address that it is given, also inside your network, so check one that a user can choose. `post` is
  never sent twice; use `put` and `delete` only where doing it twice has the same result.
- **Logging:** The JSON writer reserves 4,096 of its 65,536 slots for warnings, errors and fatal events.
  When the available slots fill, it drops new entries and increments counters. Even priority events can be
  lost if the entire queue fills. Shutdown waits up to 1.5 seconds for delivery. Use a durable sink for
  records that must survive outages.
- **Migration:** apply V1__used_proofs.sql and V2__tune_used_proofs.sql in order, and give its database user the
  rights in `src/main/resources/db/migration/afterMigrate.sql`.

`src/test/scala/application/ApplicationSpec.scala` is a small application with a database.

## Adding a route

```scala
val routes: ApiRoutes = authMiddleware.protect(OAuthScope(ScopeToken("accounts:read")))(Routes(
  Method.GET / "accounts" -> handler { (_: Request) =>
    ZIO.serviceWith[AccessTokenClaims](claims => Response.text(claims.sub))
  }
))
```

The server only takes `ApiRoutes`, so a route without `protect` does not compile. For one that needs no
token, write `ApiRoutes.public(Routes(...))` and say why.

For routes that read and change data, `protect(read, write)` takes two scopes: `GET` and `HEAD` need the first one and
every other method the second. `protect(read, write, writeAuthentication)` additionally requires recent or step-up user
authentication for mutating routes. For sensitive routes (such as payments or deletions), `protectWithFreshCheck`
asks the authorization server on each request. A fresh check supersedes older pending cache writes
on that instance. Requests already waiting for an earlier answer can still finish with it.

### Asking for a new login

A token can be used long after its user logged in, by whoever sits at the open computer. For a route that can do
much harm, ask for a login of just before ([RFC 9470](https://www.rfc-editor.org/rfc/rfc9470)):

```scala
authMiddleware.protect(OAuthScope(ScopeToken("accounts:write")), AuthenticationRequirements(NonNegativeDuration(5, MINUTES)))(Routes(...))
```

After that time the answer is 401 with `error="insufficient_user_authentication"` and `max_age="300"`. The client
sends the user to the authorization server with the same `max_age`, and repeats the request with the new token. A
refreshed token does not help: it keeps the time of the login.

- The token needs `auth_time`, so a program without a user can never use such a route.
- `AuthenticationRequirements(..., List(Acr("...")))` also asks for a way to log in, such as with a second factor. The names
  are those of the authorization server.

### What `protect` does not check

`protect` checks who sends the request and the scope. It does not check whose data is asked for: each route
does that itself, see [Whose data is it](#whose-data-is-it).

`ProfileRoutes` (`GET /me`) is a complete example. A new feature gets a folder with its name in each
package that it needs, such as `http/accounts` for its routes, `service/accounts` and
`model/accounts`. Add its routes and scopes to the `ApiDefinition`.

### Whose data is it

A token with `accounts:read` says that the caller may read accounts, not which ones. It is like the key card
of a hotel: it proves that you are a guest, but something still has to check that it opens only your room.

Say that Anna owns account 1 and Ben owns account 2. Anna's token is valid, with `sub` `anna` and the scope
`accounts:read`:

| Anna sends | `protect` | What has to happen |
|---|---|---|
| `GET /accounts/1` | Lets it through | She gets her account |
| `GET /accounts/2` | Lets it through too | 404, because it is Ben's |

She only changed the number in the address. Nothing is stolen or forged, so the checks of the token and the
proof cannot stop her, and the compiler cannot know whose account it is.

`accounts` is an example here and not in this project. Wrong, because it never looks at who is asking:

```scala
accounts.find(accountId) // SELECT id, balance FROM account WHERE id = ?
```

Right, because the user is part of the search:

```scala
ZIO.serviceWithZIO[AccessTokenClaims](claims =>
  accounts.find(accountId, owner = claims.sub) // ... WHERE id = ? AND owner = ?
)
```

The number of the account may come from the address: it only says what she wants. Who she is has to come from
the token. The authorization server signed that, so she cannot change it, but she can type anything in the
address and the body:

```
GET /accounts/2?owner=ben
```

```scala
accounts.find(accountId, owner = ownerFromAddress) // wrong: finds Ben's account, because Anna typed "ben"
accounts.find(accountId, owner = claims.sub)       // right: account 2 is not Anna's, so nothing is found
```

- The same goes for changes: `UPDATE` and `DELETE` need the owner in their `WHERE` too.
- Answer 404 when no row is found, so that nobody learns which accounts exist.
- Test it for each route with an id: Anna asks for Ben's account and gets 404.

#### What you need besides `sub`

`sub` says who is asking, but not which accounts they may use: only your own database knows that. How much it
has to know depends on the case. Start with the first, and add the others only when you need them.

**1. Each account has one owner.** `sub` and an `owner` column are enough, as above:

| id | owner |
|---|---|
| 1 | anna |
| 2 | ben |

**2. Several people use one account.** Anna and Ben share account 3. The `owner` column holds only one name, so
one of them would be refused. The names go in a table of their own, `account_access`, with a row for each
person and what they may do:

| account_id | user_id | can_view | can_pay |
|---|---|---|---|
| 1 | anna | yes | yes |
| 2 | ben | yes | yes |
| 3 | anna | yes | yes |
| 3 | ben | yes | no |

`sub` is still what you search with, but in this table:

```sql
SELECT a.id, a.balance
FROM account a
JOIN account_access x ON x.account_id = a.id
WHERE a.id = ?       -- from the address: what she wants
  AND x.user_id = ?  -- from the token: who she is
  AND x.can_view     -- what she may do with it
```

**3. An app may see only some of a user's accounts.** Anna uses a budgeting app. Its token also has her
`sub`, because it acts for her, and names the app in `client_id`. With only `sub` and the scope, the app could
read all her accounts. If she allowed only account 1, the route has to find that choice in one of these:

| Where | When |
|---|---|
| Your own database: a table with `sub`, `client_id` and the account | Your own system asks her which accounts to share. Works with every authorization server |
| `authorization_details` in the token ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396), section 9.1) | The authorization server asks her, and supports it |
| `authorization_details` in the answer of the introspection (section 9.2) | The same |

It looks like this. Which fields it has, such as `accounts`, is up to you and your authorization server:

```json
"authorization_details": [{ "type": "account_information", "accounts": ["1"] }]
```

This server refuses such a token, because it would let the app see all accounts otherwise. To use it, read it in
`AccessTokenClaims` or `IntrospectionResponse`, where it is an `UnreadMember` now, no longer refuse it in
`TokenClaimsPolicyValidator`, and check both in the route: Anna may use the account, and the app may see it. Keycloak
26.8.2 refuses it, so there it has to be your own database.

If only your own apps use the API, and may see all that their user can see, you need none of this.

Some other cases:

| Case | What it also needs |
|---|---|
| Several ids in one request: a transfer from account 1 to 2 | A check for each id. Anna must be allowed to pay from account 1, but 2 may be somebody else's |
| Support staff | A scope and routes of their own, and a record of who looked at what |
| A program without a user | `sub` is then the program, so decide what each one may see |

So the whole rule is: take who is asking from the token, and look up in your own database what they may do
with exactly this item. If an app may see less than its user, look that up too.

## Where things are

Everything is in the package `resourceserver`. The first folder says what a class does, and the one
inside it what it is about, such as `config/dpop`, `service/dpop` and `repository/dpop`.

| Package | What is in it | Uses |
|---|---|---|
| `resourceserver` | `ResourceServerApp`, the main class of an application, `ResourceServer`, which puts the parts together, and `Main`, the example | all |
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
| `ACCESS_TOKEN_ALGORITHMS` | `ES256,PS256,Ed25519,EdDSA` | What tokens may be signed with. `PS256` is [the best choice](docs/message-authentication.md#which-signature-algorithm-to-use). The server does not start when `JWKS_URI` has no key for it |
| `DPOP_ALGORITHMS` | `ES256,PS256,Ed25519,EdDSA` | The same for DPoP proofs. Clients are told which ones |
| `JWKS_URI` | | Its public keys |
| `INTROSPECTION_URI` | | Its introspection endpoint |
| `INTROSPECTION_CACHE_SECONDS` | `10` | How late a revocation can take effect, 0 to 60 |
| `CLIENT_ID` | | The name of this API at the authorization server |
| `CLIENT_PRIVATE_KEY` | | A private JWK: EC on P-256, Ed25519, or RSA of 2048 to 8192 bits (the best choice, with 3072). Register the public key there, for `private_key_jwt` |
| `CLIENT_ASSERTION_AUDIENCE` | `ISSUER` | Optional `aud` override for `private_key_jwt` assertions (e.g., the introspection endpoint URI for providers that expect it) |
| `DPOP_NONCE_KEY` | | `openssl rand -base64 32`. The same on every server |
| `DPOP_NONCE_PREVIOUS_KEY` | none | A second key that is accepted, for changing the first |
| `DATABASE_HOST`, `_NAME`, `_USER`, `_PASSWORD` | | PostgreSQL, for the used proofs |
| `DATABASE_PORT` | `5432` | |
| `DATABASE_TLS` | `verified` | `disabled` is only allowed with `ENVIRONMENT=development` |
| `DATABASE_POOL_SIZE` | `8` | Connections of each server. Not measured |
| `HOST`, `PORT` | `0.0.0.0`, `8080` | Where the server listens |
| `METRICS_HOST`, `METRICS_PORT` | `127.0.0.1`, `9464` | Where Prometheus reads the metrics. Set `METRICS_HOST=0.0.0.0` in containers with a `NetworkPolicy`. The port must differ from `PORT` |
| `NETTY_THREADS` | zio-http default | Optional API event-loop thread count, 1 to 256. The metrics server has its own thread. |
| `REQUEST_ID_SOURCE` | `request-id` | Choose `request-id`, `request-id-or-correlation-id` or `generate`. See [Request IDs](#request-ids). |
| `MAX_CONCURRENT_REQUESTS` | `200` | 1 to 10,000. One more gets 503. Half of this limit caps requests waiting on the authorization server. It also limits how many used proofs are written together, at most 2,000, with 5,000 more waiting |
| `MAX_CONCURRENT_REQUESTS_PER_CLIENT` | none | Optional cap on concurrent protected handlers per verified `client_id` on each server |
| `MAX_UNSENT_BYTES` | `67108864` | How much of large answers (over 64 KB) can wait in memory for slow clients, all together. One more gets 503, and an answer that is larger by itself is never sent. An answer that takes longer than 30 seconds to send is cut off |
| `SHUTDOWN_DRAIN_SECONDS` | `5` | How long it still answers after `/health/ready` turns 503 |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` (case insensitive) |
| `TRACES_URL` | none | Where [traces](#traces) are sent, such as `http://otel-collector:4318/v1/traces`. Nothing is traced without it |
| `TRACES_SAMPLE_PERCENT` | `5` | How many of 100 requests are traced, 1 to 100. Not measured |
| `TRACES_SERVICE_NAME` | `resource-server` | The name of this API in the traces |
| `ENVIRONMENT` | `production` | `development` allows `PROOF_STORE=memory` |
| `PROOF_CLEANUP_BATCHES` | 200 | Maximum PostgreSQL batches per cleanup pass (1–10,000), each deleting up to 5,000 expired proofs |
| `PROOF_STORE` | `postgres` | `memory` needs no database, but is only safe with a single server that never restarts |

Changing the nonce key takes three deployments: the new key as the previous one, then the two swapped,
then the old one removed. After the last server switches to issuing with the new key, wait at least
the nonce lifetime plus allowed clock skew before removing the old key.

## Deploying

This project is not deployed itself: an application that uses it is. This is what any of them has to take care of.

- The server speaks plain HTTP, so put a proxy that ends TLS in front of it, and let nothing else
  reach it. The proxy must pass the `Authorization`, `DPoP`, `DPoP-Nonce` and `WWW-Authenticate`
  headers on, and must not log the first two.
- If `PUBLIC_URL` has a path, the proxy removes it from requests. It also sends
  `/.well-known/oauth-protected-resource<path>` here unchanged.
- Run `src/main/resources/db/migration` with the user that owns the tables, before the new version
  starts. The user of the server itself needs `SELECT`, `INSERT`, `UPDATE` and `DELETE` on
  `used_proof`, as in `src/main/resources/db/migration/afterMigrate.sql`, and the server does not start without them.
- The certificates of the authorization server and the database must be trusted by the JVM. For a
  private authority, use `-Djavax.net.ssl.trustStore`.
- Both must support TLS 1.3. The image refuses older versions with `-Djdk.tls.client.protocols=TLSv1.3`; set
  this option yourself if you do not use the image.
- ES256 and PS256 signatures are checked by Amazon's native crypto library. Its jar holds the library
  of one platform: that of the computer that builds, or in the image that of the image's processor. The
  library is unpacked into the temporary folder, which must be writable.
  If it cannot be loaded, the server logs a warning and uses Java's own crypto, which is slower. That
  is always so on Alpine, where loading it would end the JVM.
- The image starts Java with `--enable-native-access=ALL-UNNAMED`. Without it, Java 25 logs a warning about that
  library, and a later version will refuse to load it.
- Rate-limit requests at the proxy. The per-client limit applies after authentication, so requests
  can still occupy global slots during signature verification, replay checks and introspection.
- Every answer except those of `/health` has an `X-Request-Id`, which is `requestId` in the logs. Let
  the proxy set it, and replace what clients send, so that its logs have the same one.
- The used proofs must survive a change of the database server. If its replica is behind when it
  takes over, the last proofs are forgotten, and each could be used once more until it is a minute
  old. Synchronous replication prevents that.
- Keep the clocks of the servers in sync: 10 seconds of difference are allowed.
- With the default drain, a shutdown takes at most 28 seconds. Kubernetes waits 30.
- Read the [operations guide](docs/operations.md) before enabling autoscaling or changing the
  replay database. The sample egress policy requires an authorization server labelled
  `app.kubernetes.io/name: authorization-server` in namespace `identity`. Replace that rule
  before rollout if you use an external provider.
- Adapt the examples in `deploy/` (`deployment.yml`, `migration-job.yml`, `network-policy.yml`,
  `nginx.conf` or `haproxy.cfg`, `prometheus-rules.yml`) before deployment. Match the namespace and pod labels to
  the proxy, database, authorization server, and Prometheus workloads, enforce in-cluster mTLS or
  CNI encryption between the ingress proxy and pods, supply secrets via an external secret manager,
  and run `migration-job.yml` with the schema-owner role before rolling out a new image. Include
  `nginx.conf` in the HTTP context, supply the certificate and key and adjust the upstream and rate
  limit. The example assumes a root public URL. Tune alert thresholds against observed traffic.
- `haproxy.cfg` is a whole configuration with the same rules as `nginx.conf`: use one of the two. `network-policy.yml`
  lets in pods with the label `ingress-nginx`, so change that for HAProxy.
- `deploy/deployment.yml` runs 3 to 6 pods, by their processor use. Each one opens up to `DATABASE_POOL_SIZE`
  connections, so check what PostgreSQL allows before you raise the maximum.

### Exposure windows (incident time limits)

| What | How long | Where it is set |
|---|---|---|
| Reuse of an active introspection result | 10 seconds by default from the start of the lookup. Fresh routes skip reuse | `INTROSPECTION_CACHE_SECONDS` |
| A withdrawn signing key still works | About 5 minutes, or up to 1 hour if the JWKS endpoint is unreachable | `refreshInterval` and `maxAge` in `SigningKeyConfig` |
| A DPoP nonce is accepted | 5 minutes from issuance | `lifetime` in `DpopNonceConfig` |
| A DPoP proof is accepted | 60 seconds, single use | `maxAge` in `DpopProofConfig` |

### Keycloak

Tested with Keycloak 26.8.2. This server refuses the tokens that it makes by default, so set this:

| Where | Setting | Without it |
|---|---|---|
| Realm | A client policy with the profile `fapi-2-dpop-security-profile`, for every client | Tokens are signed with RS256, which FAPI 2.0 does not allow: `AlgorithmNotAllowed` |
| Each app | Attribute `access.token.header.type.rfc9068` = `true` | `typ` is `JWT` and not `at+jwt`: `WrongType` |
| Each app | A mapper "Hardcoded claim": `client_id` with the id of this app, in the access token | The claim is missing from the tokens of users: `InvalidClaims` |
| Each app | A mapper "Audience" with your `AUDIENCE` as custom audience | `WrongAudience` |
| Each app | A mapper "Audience" with the client of this API (`CLIENT_ID`) as client audience | The introspection answers `active: false`: `Inactive` |
| The client of this API | Login with a signed JWT, and the public key of `CLIENT_PRIVATE_KEY` | The introspection is refused: 503 |
| Each app | The client scope `basic`, which every new app has, for `auth_time` | Routes with `AuthenticationRequirements` answer 401 |
| Realm | A client scope for each scope of the routes, such as `profile:read` | 403 |

A name such as `WrongType` is the `problem` in the log of this server. For a realm called `bank`:

```
ISSUER=https://auth.example.com/realms/bank
JWKS_URI=https://auth.example.com/realms/bank/protocol/openid-connect/certs
INTROSPECTION_URI=https://auth.example.com/realms/bank/protocol/openid-connect/token/introspect
```

Keycloak asks for the password again when the client sends `max_age`. Without a step-up flow of your own, `acr` says
little: it is `1` after a login with a password and also for a program without a user, and `0` when Keycloak did not
ask because the user was logged in still.

`sub` is Keycloak's id of the user, not the user name, so store that id as the owner of the data.

### Image

The image of this project only has the example with `/me`. It shows whether the server works on Linux.

`Dockerfile` describes the image, and sbt builds it, because sbt has the jars:

```
sbt --client Docker/publishLocal   # for the processor of this computer
sbt --client Docker/publish        # for amd64 and arm64, and sends it to the registry
```

Local builds default to `0.1.0` and the `localhost` registry. For a release, export
`RELEASE_VERSION` and `DOCKER_REGISTRY` before starting sbt, log in with `docker login`, and look for known
vulnerabilities before publishing. No workflow publishes it. The scan fails when a serious one has a fix:

```
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 \
  image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 <image>
sbt --client Docker/publish
docker buildx imagetools inspect <image>   # shows the digest
```

- Build a new image regularly, also when the code is the same: each build adds the newest security updates of Ubuntu.
- `Docker/publish` shows Docker's progress as `[error]`. Only the last line says whether it worked.
- The server runs as user 1001 and cannot change its own files. It also runs with a read-only file system, if `/tmp`
  is writable and may hold programs (`--read-only --tmpfs /tmp:exec`).
- More Java options go in `JDK_JAVA_OPTIONS`. Java takes 60% of the memory limit for its objects, and `-Xmx` there
  replaces that. To change `-XX:MaxDirectMemorySize=256m` or `-XX:+UseG1GC`, replace the `ENTRYPOINT`: the image's own
  value wins over `JDK_JAVA_OPTIONS`, and Java does not start with a second garbage collector there.
- Java has only the modules that the server uses. After adding a library, run the image: the tests use the whole Java
  and do not notice a missing one.

## Logs

Each line is a JSON object. These two say who used the API and how:

| Message | When | Also has |
|---|---|---|
| `Request answered` | A request that `protect` let through | `subject`, `clientId`, `tokenId` (the `jti`), `method`, `route`, `status`. `cancelled` when it took too long or the client hung up, `failed` for a mistake of ours |
| `Request refused` | One that it did not let through | `problem`, `method`, `route`, `status`, and who sent it if the token was valid, for example when a stolen one is tried without its key |

- The lines that a route logs itself have `subject`, `clientId` and `tokenId` too.
- `route` is the pattern, such as `/accounts/{id}`. The address, the body, tokens and proofs are never logged.
- In each second at most 100 refusals without a valid token are logged, and 100 with one. The next line says in
  `skipped` how many were left out. The metrics count all of them.
- `subject` is about a person, so decide who can read the logs and how long they are kept.

### Request IDs

By default the server accepts one `X-Request-Id`. Set `REQUEST_ID_SOURCE=request-id-or-correlation-id`
to accept `X-Correlation-Id` only when `X-Request-Id` is absent. Have the proxy replace both headers
if clients should not choose the ID. Set `REQUEST_ID_SOURCE=generate` to ignore both and issue a fresh UUID.

The selected header must occur once and contain 1 to 64 ASCII letters, digits, periods, underscores
or hyphens. A missing, repeated or invalid value gets a fresh UUID. The server logs `requestId`
and returns a single `X-Request-Id` even on errors. OpenTelemetry handles `traceparent` separately.

Use `resourceserver.http.RequestIds.current` to read the validated ID from the current fiber's log
annotations. Child fibers inherit the annotation. Forward it only when calling a trusted service.

```scala
import resourceserver.http.RequestIds

RequestIds.forDownstream().flatMap(headers => client.get(internalUrl, headers))
```

Pass existing outbound headers to `forDownstream(headers)` to replace their `X-Request-Id` and
preserve other headers. Without a valid annotation the supplied headers pass through unchanged.
The HTTP client never forwards IDs automatically.

## Metrics

Prometheus reads them from `http://<server>:9464/metrics`. That port has no login, so let only
Prometheus reach it: do not publish it, and in Kubernetes use a `NetworkPolicy`. The metrics hold no
tokens, and nothing that a client sent. They can still be read while the server drains.

The `requests_refused_total` labels retain their historical names for dashboard compatibility.
For example, `Replayed` in logs maps to `AlreadyUsed` in metrics. Both `Inactive` and
`IntrospectionClaimMismatch` map to `Revoked`. Use the logs to distinguish those causes.

| Metric | Labels | What it says |
|---|---|---|
| `http_request_duration_seconds` | `route`, `method`, `status` | Requests and how long they took. `_count` is their number. `/health` is not in it, nor what is refused before a route is chosen, such as a body that is too large |
| `http_requests_active` | `route`, `method` | Requests that are worked on now |
| `http_concurrent_requests_max` | | Configured concurrency limit (`MAX_CONCURRENT_REQUESTS`) |
| `http_unsent_response_bytes`, `_max` | | Bytes of large responses waiting in memory for slow clients, and the configured limit (`MAX_UNSENT_BYTES`) |
| `requests_refused_total` | `error`, `problem` | Why requests were refused, such as `InvalidToken`/`Expired` or `Busy`/`concurrency` vs `Busy`/`unsent_bytes`. `UseDpopNonce` is normal: every client starts with it |
| `dependency_call_duration_seconds` | `dependency`, `result` | Calls to `database`, `introspection` and `signing_keys`: `ok`, `failed` or `cancelled` |
| `used_proof_queue_delay_seconds` | | Delay before execution for the first item in each replay batch |
| `used_proof_batch_size`, `used_proof_waiting` | | Batch sizes written to PostgreSQL and proof checks currently waiting for or running a batch |
| `cache_entries`, `cache_evictions_total` | `cache` | Estimated cache size and cumulative evictions, sampled every five seconds |
| `introspection_in_flight`, `introspection_coalesced_total`, `introspection_backoff_refusals_total` | | Active remote calls, callers joining an outstanding request and calls refused during Retry-After |
| `used_proof_batch_duration_seconds`, `used_proof_cleanup_duration_seconds` | | Successful batch latency histogram and duration of the last successful cleanup |
| `used_proof_deleted_total`, `used_proof_cleanup_budget_total` | | Expired rows deleted and passes that reached the configured batch limit |
| `log_queue_depth`, `log_queue_saturation_total`, `log_dropped_total`, `log_writer_failures_total` | | Queued entries, saturation events, rejected entries and writer failures, sampled each second |
| `cache_lookups_total` | `cache`, `result` | Whether a cache had the answer, `hit` or `miss`. `access_tokens` are the tokens whose signature was checked before (only valid ones are counted), `introspection` what the authorization server said about them |
| `signing_keys_loaded_timestamp_seconds` | | When the keys of the authorization server were last loaded |
| `database_connections_active`, `_max` | | Use of the connection pool. Only with PostgreSQL |
| `jvm_*`, `process_*` | | Memory, garbage collection, threads and open files |

The slowest 1% of the requests of each route:
`histogram_quantile(0.99, sum by (le, route) (rate(http_request_duration_seconds_bucket[5m])))`.

The token, proof header and introspection caches charge at least 2 KiB per entry and more for larger
payloads. Each default 10,000-slot cache has a payload budget of about 19.5 MiB. Parsed objects, keys,
pending requests and cache overhead use additional memory. With caching enabled, overlapping checks
can join a pending introspection even after its cache lifetime. Freshness starts when the call starts.

The share of lookups that each cache could answer:
`sum by (cache) (rate(cache_lookups_total{result="hit"}[5m])) / sum by (cache) (rate(cache_lookups_total[5m]))`.
A new token is always a miss, and so is one whose answer has expired. Reloading the signing keys also
causes the next use of each token to miss the signature cache. So a low share means a cache that is too small only
when clients use their tokens for many requests.

## Traces

A trace shows where the time of one request went. Set `TRACES_URL` to an OpenTelemetry collector that takes OTLP over
HTTP, with protobuf. These are the parts of a request:

| Span | What it says |
|---|---|
| `GET /accounts/{id}` | The whole request, with `http.route` and `http.response.status_code` |
| `introspection_wait` | Waiting for what the authorization server says about the token. Missing when the answer was known |
| `introspection` | The call itself. Only in the trace of the request that began it, when several wait for one call |
| `used_proofs` | Recording the DPoP proof, with the time in which it waited for its batch |
| `database` | Each call that the application makes with `PostgresDatabase` |

- The log lines of a traced request have its `traceId`.
- An application adds a part with `Tracing.span("name")(work)`. Use a fixed name, and never one with data in it.
- Traces hold no tokens, subjects, client ids, paths or messages of failures.
- A `traceparent` that is sent here is only linked to. Otherwise a client could have all of its requests traced.
- When the collector cannot be reached, an error is logged and the traces are lost. Requests never wait for it.

## Development

```
sbt --client test
sbt --client testFull             # rerun every suite without cached test results
sbt --client run
sbt --client Docker/publishLocal   # the Docker image
```

The tests need Docker, for PostgreSQL.

GitHub runs them on Java 21 and 25 for every push and pull request to `main`, and every night
(`.github/workflows/ci.yml`). In the branch protection, require the check `CI passed`.

GitHub cannot read an sbt build, so it does not warn about known vulnerabilities in the libraries. The
nightly run scans the [image](#image) for them, and fails when a serious one has a fix.

### Load test

`bench/loadtest/run.sh` builds the server and measures it with its production settings and logs, PostgreSQL and an
authorization server, each in a process of its own. It needs `wrk` and PostgreSQL 19. The start of the script says how
to compare two builds, use a slow disk or record a profile.

Use `SCENARIOS="dpop dpop-memory dpop-uncached"` to compare PostgreSQL and in-memory replay
storage with a 10-second introspection cache, then PostgreSQL with a remote check per request.
Authenticated runs require HTTP 200 on every measured request. The harness rejects exhausted proof
files and socket errors. RATE controls the proof supply (default 65,000 per second), not the offered
request rate. Warmup and measurement default to four seconds each. Shorten runs if proof generation takes so long that the nonce or proofs expire.
The p95 column uses microseconds. The median and p99 columns include their units.

To measure multiple JVMs on one machine, run `INSTANCES=2 THREADS=4 SCENARIOS=dpop bench/loadtest/run.sh`.
Each instance uses the same nonce key, public URL, authorization server and PostgreSQL database.
The client distributes threads evenly across the API ports, starting at 18080. Metrics ports start
at 19464. Keep total connections and threads fixed between runs. Separate JVMs on one machine
still share its CPU and disk. This setup excludes load-balancer overhead.

Compare one setting at a time. `NETTY_THREADS=2` changes the API event loops, while
`SERVER_OPTIONS="-XX:ActiveProcessorCount=4"` changes the JVM's view of available processors.
`LOG_LEVEL=warn` excludes successful request logs and other info messages. Keep info logging enabled
when the request audit trail is required. Compare successful throughput, tail latency and CPU per request.

Use `sbt --client "bench/Jmh/run"` to measure individual operations. For example,
`sbt --client "bench/Jmh/run -prof gc MetricsBench"` reports time and allocation for an instrumented route,
the combined HTTP middleware and a timed database effect. These use in-process work with no network or database I/O.

Requests with a DPoP proof on an Apple M1 (8 cores) that also ran the client and the database, with 64 connections:

| Database | Requests per second | Median | Slowest 1% |
|---|---|---|---|
| Fast disk | about 15,000 | 3.4 ms | over 29 to 42 ms |
| Slow disk (about 10 ms for each write) | about 5,300 | 11 ms | over 45 ms |

Other programs on the computer change these numbers by a third, so compare two builds in the same run. Two things
keep a request cheap:

- **The token** is hashed once per request. For up to 5 minutes the server can reuse the verified claims if the
  same signing key is still loaded. The cache keeps the digest, key ID, signing key and claims. The server checks
  the current keys, times, issuer and audience on every request. Each request still needs its own proof and passes
  through the revocation check.
- **The used proofs** that arrive while the database is writing are written together, in one statement.

`sbt --client "Test/runMain resourceserver.ResourceServerLoadTest"` is a simpler one that needs only Docker.
