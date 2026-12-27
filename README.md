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
val routes: Routes[Any, Response] = Routes(
  Method.GET / "accounts" -> handler { (_: Request) =>
    ZIO.serviceWith[AccessTokenClaims](claims => Response.text(claims.sub))
  }
) @@ authMiddleware.requires(Scope(ScopeToken("accounts:read")))
```

`ProfileRoutes` (`GET /me`) is a complete example. A new feature gets a folder with its name in each
package that it needs, such as `http/accounts` for its routes, `service/accounts` and
`model/accounts`. Add its routes and scopes in `ResourceServer`.

## Where things are

Everything is in the package `resourceserver`. The first folder says what a class does, and the one
inside it what it is about, such as `config/dpop`, `service/dpop` and `repository/dpop`.

| Package | What is in it | Uses |
|---|---|---|
| `resourceserver` | `Main`, and `ResourceServer`, which puts the parts together | all |
| `http` | `middleware` (`AuthMiddleware` and the limits), `error` (`ApiError` turns every error into its answer), the routes of the server itself, and those of the features (`profile`) | `service` |
| `service` | The decisions. `RequestVerifier` says whether a request may use the API | `repository`, `client` |
| `repository` | The used proofs and the signing keys, stored or kept in memory | `client`, `infra` |
| `client` | Calls to the authorization server | `infra` |
| `infra` | HTTP client, database connection, retries, logging | `config` |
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
  starts. The server only checks that its table is there. Its own user needs `SELECT`, `INSERT`,
  `UPDATE` and `DELETE` on `used_proof`.
- The certificates of the authorization server and the database must be trusted by the JVM. For a
  private authority, use `-Djavax.net.ssl.trustStore`.
- ES256 and PS256 signatures are checked by Amazon's native crypto library. Its jar holds the library
  of one platform, and `project/Dependencies.scala` takes that of the computer that builds: build on
  the platform that the server runs on. The library is unpacked into the temporary folder, which must
  be writable. If it cannot be loaded, the server logs a warning and uses Java's own crypto, which is
  slower. Not tried on Linux yet, nor on Alpine.
- Start Java with `--enable-native-access=ALL-UNNAMED`. Without it, Java 25 logs a warning about that
  library, and a later version will refuse to load it.
- Keep the clocks of the servers in sync: 10 seconds of difference are allowed.
- With the default drain, a shutdown takes at most 28 seconds. Kubernetes waits 30.

## Development

```
sbt --client test
sbt --client run
```

The tests need Docker, for PostgreSQL.

`sbt --client "Test/runMain resourceserver.ResourceServerLoadTest"` measures how many requests per
second the whole server answers. It takes about a minute, and is not one of the tests. On an Apple M1
that also ran the client and the database, with 64 connections:

| Signatures checked by | Requests per second | Slowest 1% |
|---|---|---|
| Java | 3,000 to 3,300 | over 41 to 61 ms |
| The native library | 4,100 to 6,400 | over 36 to 82 ms |

The database of this test does not wait for the disk, so a real one is slower.
