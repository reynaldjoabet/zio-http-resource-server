package resourceserver

import java.time.Instant
import java.util.concurrent.TimeUnit.MINUTES

import zio.*
import zio.http.{handler, Method, Response, Routes}
import zio.test.*

import resourceserver.config.dpop.DpopNonceConfig
import resourceserver.http.middleware.AuthMiddleware
import resourceserver.http.profile.ProfileRoutes
import resourceserver.http.ApiDefinition
import resourceserver.model.token.AuthenticationRequirements
import resourceserver.model.PositiveDuration
import resourceserver.testkit.{TestDatabase, TestHttpClient, TestResourceServer}
import resourceserver.testkit.TestCredentials.*
import resourceserver.testkit.TestHttpClient.Reply
import resourceserver.testkit.TestResourceServer.start

/**
  * The whole server, with an authorization server over TLS and PostgreSQL. Only clients send it
  * requests here.
  */
object ResourceServerSpec extends ZIOSpecDefault {

  private def challenge(reply: Reply): String = reply.headers.getOrElse("www-authenticate", "")

  private def refuses(name: String, status: Int, error: String)(
      send: TestResourceServer => Task[Reply]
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
    test("asks for a new login when the last one is too long ago, and says how long is allowed") {
      val api = ApiDefinition(
        List(ProfileRoutes.ReadScopeToken),
        _.protect(
          ProfileRoutes.ReadScope,
          AuthenticationRequirements(PositiveDuration(5, MINUTES))
        )(
          Routes(Method.GET / "me" -> handler(Response.ok))
        )
      )
      def loggedIn(secondsAgo: Long) = (claims: Map[String, String]) =>
        claims.updated("auth_time", Instant.now.minusSeconds(secondsAgo).getEpochSecond.toString)
      for {
        client  <- start(api = _ => ZIO.succeed(api))
        old     <- client.newToken(loggedIn(400)).flatMap(client.getWithNonce(_))
        without <- client.newToken().flatMap(client.getWithNonce(_))
        fresh   <- client.newToken(loggedIn(10)).flatMap(client.getWithNonce(_))
      } yield assertTrue(
        List(old, without).forall(reply =>
          reply.status == 401 &&
            challenge(reply).contains("error=\"insufficient_user_authentication\"") &&
            challenge(reply).contains("max_age=\"300\"")
        ),
        fresh.status == 200
      )
    },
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
    test("shows metrics to Prometheus on a port of their own, without anything a client sent") {
      for {
        client  <- start()
        token   <- client.newToken()
        _       <- client.getWithNonce(token)
        _       <- client.newToken(_.updated("scope", "\"other\"")).flatMap(client.getWithNonce(_))
        _       <- TestHttpClient.send(client.port, "/secret-path")
        _       <- ZIO.succeed(client.authorizationServer.setDown(true))
        _       <- client.getWithNonce(token)
        public  <- TestHttpClient.send(client.port, "/metrics")
        other   <- TestHttpClient.send(client.metricsPort, "/me")
        expected = List(
                     List(
                       "http_request_duration_seconds_count{",
                       "route=\"/me\"",
                       "status=\"200\""
                     ),
                     List("http_request_duration_seconds_count{", "status=\"404\""),
                     List("requests_refused_total{", "error=\"InsufficientScope\""),
                     List("requests_refused_total{", "problem=\"introspection\""),
                     List("dependency=\"introspection\"", "result=\"failed\""),
                     List("dependency=\"introspection\"", "result=\"ok\""),
                     List("dependency=\"database\"", "result=\"ok\""),
                     List("signing_keys_loaded_timestamp_seconds "),
                     List("database_connections_max "),
                     List("jvm_memory_used_bytes{")
                   )
        missing = (reply: Reply) =>
                    expected.filterNot(parts =>
                      reply.body.linesIterator.exists(line => parts.forall(line.contains(_)))
                    )
        // They are published every second, but a busy computer can take much longer
        metrics <-
          TestHttpClient
            .send(client.metricsPort, "/metrics")
            .repeat(
              Schedule.spaced(200.millis) *> Schedule.recurUntil[Reply](missing(_).isEmpty) <*
                Schedule.upTo(30.seconds)
            )
      } yield assertTrue(
        missing(metrics).isEmpty,
        public.status == 404,
        other.status == 404,
        metrics.status == 200,
        metrics.headers.get("content-type").contains("text/plain; version=0.0.4; charset=utf-8"),
        metrics.body.endsWith("\n"),
        !metrics.body.contains("secret-path"),
        !metrics.body.contains("user-1"),
        !metrics.body.contains("client-1"),
        !metrics.body.contains(token)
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
