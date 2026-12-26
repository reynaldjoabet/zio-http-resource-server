package resourceserver

import java.time.Instant
import java.util.UUID

import zio.*
import zio.test.*

import resourceserver.config.dpop.{DpopNonceConfig, ProofStoreConfig}
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.config.keys.*
import resourceserver.config.token.*
import resourceserver.config.ServerConfig
import resourceserver.http.middleware.AuthMiddleware
import resourceserver.model.{
  ClientId,
  HostName,
  Issuer,
  Port,
  PositiveDuration,
  PublicUrl,
  RequestLimit
}
import resourceserver.model.introspection.ClientSigningKey
import resourceserver.testkit.{TestAuthorizationServer, TestDatabase, TestHttpClient}
import resourceserver.testkit.TestCredentials.*
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.JWKSet
import resourceserver.model.jose.AudienceMember
import resourceserver.testkit.TestHttpClient.Reply

/**
  * The whole server, with an authorization server over TLS and PostgreSQL. Only clients send it
  * requests here.
  */
object ResourceServerSpec extends ZIOSpecDefault {

  private val apiKey = ECKeyGenerator(Curve.P_256).generate

  /**
    * A client with a token and a key, that changes what it sends when a test says so.
    */
  private final class TestClient(val port: Port, val authorizationServer: TestAuthorizationServer) {

    def newToken(
        claims: Map[String, String] => Map[String, String] = identity
    ): UIO[String] = Clock.instant.map(now =>
      token(claims =
        all =>
          claims(
            all ++ Map(
              "iat"   -> now.getEpochSecond.toString,
              "exp"   -> (now.getEpochSecond + 300).toString,
              "jti"   -> s"\"${UUID.randomUUID}\"",
              "scope" -> "\"profile:read\""
            )
          )
      )
    )

    def newProof(
        token: String,
        nonce: Option[String],
        claims: Map[String, String] => Map[String, String] = identity
    ): UIO[String] = Clock.instant.map(now =>
      proof(
        token,
        claims = all =>
          claims(
            (all - "nonce") ++ Map(
              "htu" -> "\"https://api.example/v1/me\"",
              "iat" -> now.getEpochSecond.toString,
              "jti" -> s"\"${UUID.randomUUID}\""
            ) ++ nonce.map(value => "nonce" -> s"\"$value\"")
          )
      )
    )

    def get(token: String, proofs: String*): Task[Reply] =
      TestHttpClient.send(
        port,
        "/me",
        ("Authorization" -> s"DPoP $token") :: proofs.toList.map("DPoP" -> _)
      )

    /**
      * As a client does it: once without a nonce, to get one.
      */
    def nonce(token: String): Task[String] =
      newProof(token, None).flatMap(get(token, _)).map(_.headers.getOrElse("dpop-nonce", ""))

    def getWithNonce(
        token: String,
        claims: Map[String, String] => Map[String, String] = identity
    ): Task[Reply] =
      nonce(token).flatMap(value => newProof(token, Some(value), claims)).flatMap(get(token, _))

  }

  private def start(
      nonceConfig: DpopNonceConfig = DpopNonceConfig(nonceKey()),
      database: Option[TestDatabase] = None
  ): RIO[Scope, TestClient] =
    for {
      authorization <- TestAuthorizationServer.start(
                         JWKSet(java.util.List.of(serverKey, serverRsaKey)),
                         apiKey
                       )
      store <- database.fold(TestDatabase.scoped())(ZIO.succeed(_))
      port  <- TestHttpClient.freePort
      config = ServerConfig(
                 HostName("127.0.0.1"),
                 port,
                 PublicUrl("https://api.example/v1"),
                 RequestLimit(50),
                 PositiveDuration(0, java.util.concurrent.TimeUnit.SECONDS),
                 AccessTokenConfig(
                   Issuer("https://as.example"),
                   AudienceMember("https://api.example")
                 ),
                 SigningKeyConfig(authorization.jwksUri),
                 IntrospectionConfig(
                   authorization.introspectionUri,
                   ClientId("api"),
                   valueOf(ClientSigningKey.either(apiKey.toJSONString)),
                   cacheTime = PositiveDuration(0, java.util.concurrent.TimeUnit.SECONDS)
                 ),
                 nonceConfig,
                 ProofStoreConfig.Postgres(store.config)
               )
      running <- ResourceServer
                   .run(config, authorization.trust)
                   .mapError(failure => RuntimeException(failure.toString))
                   .forkScoped
      _ <- TestHttpClient
             .send(port, "/health/ready")
             .retry(Schedule.spaced(50.millis) && Schedule.recurs(400))
             .raceFirst(running.join)
    } yield TestClient(port, authorization)

  private def challenge(reply: Reply): String = reply.headers.getOrElse("www-authenticate", "")

  private def refuses(name: String, status: Int, error: String)(
      send: TestClient => Task[Reply]
  ) =
    test(s"refuses $name") {
      for {
        client <- start()
        reply  <- send(client)
      } yield assertTrue(
        reply.status == status,
        challenge(reply).contains(s"error=\"$error\""),
        reply.body.contains(s"\"error\":\"$error\""),
        reply.headers.get("cache-control").contains("no-store")
      )
    }

  def spec = suite("ResourceServer")(
    test("asks for a nonce, and then answers the owner of the token") {
      for {
        client <- start()
        token  <- client.newToken()
        first  <- client.newProof(token, None).flatMap(client.get(token, _))
        nonce   = first.headers.getOrElse("dpop-nonce", "")
        reply  <- client.newProof(token, Some(nonce)).flatMap(client.get(token, _))
      } yield assertTrue(
        first.status == 401,
        challenge(first).contains("error=\"use_dpop_nonce\""),
        reply.status == 200,
        reply.body == """{"subject":"user-1","client":"client-1","scope":"profile:read"}""",
        reply.headers.get("cache-control").contains("no-store")
      )
    },
    test("a request without credentials is told where to get a token, and without an error code") {
      for {
        client <- start()
        reply  <- TestHttpClient.send(client.port, "/me")
        inUrl  <- client
                   .newToken()
                   .flatMap(token => TestHttpClient.send(client.port, s"/me?access_token=$token"))
        metadata <- TestHttpClient.send(client.port, "/.well-known/oauth-protected-resource/v1")
      } yield assertTrue(
        reply.status == 401,
        inUrl.status == 401,
        !challenge(reply).contains("error"),
        challenge(reply).contains(
          "resource_metadata=\"https://api.example/.well-known/oauth-protected-resource/v1\""
        ),
        metadata.status == 200,
        metadata.body.contains("\"resource\":\"https://api.example/v1\""),
        metadata.body.contains("\"authorization_servers\":[\"https://as.example\"]"),
        metadata.body.contains("\"dpop_bound_access_tokens_required\":true")
      )
    },
    refuses("a bound token sent as Bearer", 401, "invalid_token")(client =>
      client
        .newToken()
        .flatMap(token =>
          TestHttpClient.send(client.port, "/me", List("Authorization" -> s"Bearer $token"))
        )
    ),
    refuses("two Authorization headers", 400, "invalid_request")(client =>
      for {
        token <- client.newToken()
        proof <- client.newProof(token, None)
        reply <- TestHttpClient.send(
                   client.port,
                   "/me",
                   List(
                     "Authorization" -> s"DPoP $token",
                     "Authorization" -> s"DPoP $token",
                     "DPoP"          -> proof
                   )
                 )
      } yield reply
    ),
    refuses("two proofs", 401, "invalid_dpop_proof")(client =>
      for {
        token  <- client.newToken()
        nonce  <- client.nonce(token)
        first  <- client.newProof(token, Some(nonce))
        second <- client.newProof(token, Some(nonce))
        reply  <- client.get(token, first, second)
      } yield reply
    ),
    refuses("a token without a proof", 401, "invalid_dpop_proof")(client =>
      client.newToken().flatMap(client.get(_))
    ),
    refuses("a proof for the address behind the proxy", 401, "invalid_dpop_proof")(client =>
      client
        .newToken()
        .flatMap(
          client.getWithNonce(_, _.updated("htu", s"\"http://localhost:${client.port}/me\""))
        )
    ),
    refuses("an expired token", 401, "invalid_token")(client =>
      client
        .newToken(_.updated("exp", Instant.now.minusSeconds(11).getEpochSecond.toString))
        .flatMap(client.getWithNonce(_))
    ),
    refuses("a token without the scope", 403, "insufficient_scope")(client =>
      client.newToken(_.updated("scope", "\"other\"")).flatMap(client.getWithNonce(_))
    ),
    refuses("a revoked token", 401, "invalid_token")(client =>
      for {
        token  <- client.newToken()
        before <- client.getWithNonce(token)
        _      <- ZIO.succeed(client.authorizationServer.revoke(token))
        after  <- client.getWithNonce(token)
        _      <- ZIO.fail(IllegalStateException("Refused before")).unless(before.status == 200)
      } yield after
    ),
    test("two servers with the same database and nonce key accept a proof once") {
      for {
        database   <- TestDatabase.scoped()
        nonceConfig = DpopNonceConfig(nonceKey())
        first      <- start(nonceConfig, Some(database))
        second     <- start(nonceConfig, Some(database))
        token      <- first.newToken()
        nonce      <- first.nonce(token)
        proof      <- first.newProof(token, Some(nonce))
        replies    <-
          ZIO.foreachPar(1 to 20)(n => (if (n % 2 == 0) first else second).get(token, proof))
      } yield assertTrue(
        replies.count(_.status == 200) == 1,
        replies.count(challenge(_).contains("invalid_dpop_proof")) == 19
      )
    },
    test("refuses every request while the authorization server is down, and works again later") {
      for {
        client <- start()
        token  <- client.newToken()
        nonce  <- client.nonce(token)
        send    = client.newProof(token, Some(nonce)).flatMap(client.get(token, _))
        _      <- ZIO.succeed(client.authorizationServer.setDown(true))
        down   <- send
        live   <- TestHttpClient.send(client.port, "/health/live")
        _      <- ZIO.succeed(client.authorizationServer.setDown(false))
        up     <- send
      } yield assertTrue(
        down.status == 503,
        down.headers.get("retry-after").contains("1"),
        challenge(down).isEmpty,
        live.status == 200,
        up.status == 200
      )
    },
    test("refuses bodies and headers that are too large, and answers other paths with 404") {
      for {
        client <- start()
        body   <- TestHttpClient.send(client.port, "/me", method = "POST", body = "a" * 70_000)
        header <- TestHttpClient.send(client.port, "/me", List("X-Large" -> "a" * 50_000))
        // On the same connection, which has to work still
        other <- TestHttpClient.send(client.port, "/other")
      } yield assertTrue(
        body.status == 413,
        header.status == 431,
        other.status == 404,
        other.body.contains("not_found")
      )
    },
    test("the address in the proof is that of the path the routes see") {
      def path(sent: String) =
        AuthMiddleware.path(
          zio.http.Request.get(
            zio.http.URL.decode(sent).fold(error => throw error, identity)
          )
        )
      assertTrue(
        path("/") == "/",
        path("/a/b") == "/a/b",
        path("/a/") == "/a/",
        path("/a//b/../c?d=e") == "/a/c",
        path("/a%2Fb/%7Ec") == "/a%2Fb/~c",
        path("/%C3%A9/a:b@c") == "/%C3%A9/a:b@c"
      )
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging @@ TestAspect.timeout(60.seconds)

}
