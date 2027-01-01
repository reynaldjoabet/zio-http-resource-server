package resourceserver

import java.time.Instant
import java.util.concurrent.TimeUnit.MINUTES

import zio.*
import zio.http.{handler, Method, Response, Routes}
import zio.test.*

import resourceserver.config.dpop.DpopNonceConfig
import resourceserver.config.tracing.TracingConfig
import resourceserver.http.middleware.AuthMiddleware
import resourceserver.http.profile.ProfileRoutes
import resourceserver.http.ApiDefinition
import resourceserver.model.jose.SignatureAlgorithms
import resourceserver.model.token.AuthenticationRequirements
import resourceserver.model.tracing.{SamplePercent, TracesUrl}
import resourceserver.model.NonNegativeDuration
import resourceserver.testkit.{TestDatabase, TestHttpClient, TestResourceServer, TestTraceCollector}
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
        testResourceServer <- start()
        reply              <- send(testResourceServer)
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
        testResourceServer <- start()
        token              <- testResourceServer.newToken()
        firstReply         <-
          testResourceServer.newProof(token, None).flatMap(testResourceServer.get(token, _))
        nonce  = firstReply.headers.getOrElse("dpop-nonce", "")
        reply <-
          testResourceServer.newProof(token, Some(nonce)).flatMap(testResourceServer.get(token, _))
      } yield assertTrue(
        firstReply.status == 401,
        challenge(firstReply).contains("error=\"use_dpop_nonce\""),
        reply.status == 200,
        reply.body == """{"subject":"user-1","client":"client-1","scope":"profile:read"}""",
        reply.headers.get("cache-control").contains("no-store")
      )
    },
    test("a request without credentials is told where to get a token, and without an error code") {
      for {
        testResourceServer <- start()
        reply              <- TestHttpClient.send(testResourceServer.port, "/me")
        inUrl              <- testResourceServer
                   .newToken()
                   .flatMap(token =>
                     TestHttpClient.send(testResourceServer.port, s"/me?access_token=$token")
                   )
        metadata <-
          TestHttpClient.send(testResourceServer.port, "/.well-known/oauth-protected-resource/v1")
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
    refuses("a bound token sent as Bearer", 401, "invalid_token")(testResourceServer =>
      testResourceServer
        .newToken()
        .flatMap(token =>
          TestHttpClient
            .send(testResourceServer.port, "/me", List("Authorization" -> s"Bearer $token"))
        )
    ),
    refuses("two Authorization headers", 400, "invalid_request")(testResourceServer =>
      for {
        token <- testResourceServer.newToken()
        proof <- testResourceServer.newProof(token, None)
        reply <- TestHttpClient.send(
                   testResourceServer.port,
                   "/me",
                   List(
                     "Authorization" -> s"DPoP $token",
                     "Authorization" -> s"DPoP $token",
                     "DPoP"          -> proof
                   )
                 )
      } yield reply
    ),
    refuses("two proofs", 401, "invalid_dpop_proof")(testResourceServer =>
      for {
        token       <- testResourceServer.newToken()
        nonce       <- testResourceServer.nonce(token)
        firstProof  <- testResourceServer.newProof(token, Some(nonce))
        secondProof <- testResourceServer.newProof(token, Some(nonce))
        reply       <- testResourceServer.get(token, firstProof, secondProof)
      } yield reply
    ),
    refuses("a token without a proof", 401, "invalid_dpop_proof")(testResourceServer =>
      testResourceServer.newToken().flatMap(testResourceServer.get(_))
    ),
    refuses("a proof for the address behind the proxy", 401, "invalid_dpop_proof")(
      testResourceServer =>
        testResourceServer
          .newToken()
          .flatMap(
            testResourceServer.getWithNonce(
              _,
              _.updated("htu", s"\"http://localhost:${testResourceServer.port}/me\"")
            )
          )
    ),
    refuses("an expired token", 401, "invalid_token")(testResourceServer =>
      testResourceServer
        .newToken(_.updated("exp", Instant.now.minusSeconds(11).getEpochSecond.toString))
        .flatMap(testResourceServer.getWithNonce(_))
    ),
    refuses("a token without the scope", 403, "insufficient_scope")(testResourceServer =>
      testResourceServer
        .newToken(_.updated("scope", "\"other\""))
        .flatMap(testResourceServer.getWithNonce(_))
    ),
    refuses("a revoked token", 401, "invalid_token")(testResourceServer =>
      for {
        token                 <- testResourceServer.newToken()
        replyBeforeRevocation <- testResourceServer.getWithNonce(token)
        _                     <- ZIO.succeed(testResourceServer.authorizationServer.revoke(token))
        replyAfterRevocation  <- testResourceServer.getWithNonce(token)
        _                     <- ZIO
               .fail(IllegalStateException("Refused before"))
               .unless(replyBeforeRevocation.status == 200)
      } yield replyAfterRevocation
    ),
    test("with PS256 only, refuses other tokens and proofs, and tells clients") {
      val ps256     = valueOf(SignatureAlgorithms.parse("PS256"))
      val tokenInfo = (_: Map[String, String]) ++ Map("alg" -> "\"PS256\"", "kid" -> "\"rsa\"")
      // The same key as the server, because making another one takes long
      val clientRSA  = serverRSAKey
      val boundToRSA = (_: Map[String, String]) +
        ("cnf" -> s"""{"jkt":"${thumbprint(clientRSA)}"}""")
      val proofInfo = (_: Map[String, String]) ++
        Map("alg" -> "\"PS256\"", "jwk" -> clientRSA.toPublicJWK.toJSONString)
      for {
        testResourceServer <- start(tokenAlgorithms = ps256, dpopAlgorithms = ps256)
        oldToken           <- testResourceServer.newToken()
        oldTokenReply      <-
          testResourceServer.newProof(oldToken, None).flatMap(testResourceServer.get(oldToken, _))
        // Only its proof is signed with ES256
        token         <- testResourceServer.newToken(header = tokenInfo, sign = withPS256(serverRSAKey))
        oldProofReply <-
          testResourceServer.newProof(token, None).flatMap(testResourceServer.get(token, _))
        newToken <- testResourceServer.newToken(boundToRSA, tokenInfo, withPS256(serverRSAKey))
        send      = (nonce: Option[String]) =>
                 testResourceServer
                   .newProof(newToken, nonce, header = proofInfo, sign = withPS256(clientRSA))
                   .flatMap(testResourceServer.get(newToken, _))
        firstReply <- send(None)
        reply      <- send(firstReply.headers.get("dpop-nonce"))
        metadata   <-
          TestHttpClient.send(testResourceServer.port, "/.well-known/oauth-protected-resource/v1")
      } yield assertTrue(
        oldTokenReply.status == 401,
        challenge(oldTokenReply).contains("error=\"invalid_token\""),
        challenge(oldTokenReply).contains("algs=\"PS256\""),
        oldProofReply.status == 401,
        challenge(oldProofReply).contains("error=\"invalid_dpop_proof\""),
        reply.status == 200,
        metadata.body.contains("\"dpop_signing_alg_values_supported\":[\"PS256\"]")
      )
    },
    test("asks for a new login when the last one is too long ago, and says how long is allowed") {
      val api = ApiDefinition(
        List(ProfileRoutes.ReadScopeToken),
        _.protect(
          ProfileRoutes.ReadScope,
          AuthenticationRequirements(NonNegativeDuration(5, MINUTES))
        )(
          Routes(Method.GET / "me" -> handler(Response.ok))
        )
      )
      def loggedIn(secondsAgo: Long) = (claims: Map[String, String]) =>
        claims.updated("auth_time", Instant.now.minusSeconds(secondsAgo).getEpochSecond.toString)
      for {
        testResourceServer <- start(api = _ => ZIO.succeed(api))
        oldReply           <-
          testResourceServer.newToken(loggedIn(400)).flatMap(testResourceServer.getWithNonce(_))
        without    <- testResourceServer.newToken().flatMap(testResourceServer.getWithNonce(_))
        freshReply <-
          testResourceServer.newToken(loggedIn(10)).flatMap(testResourceServer.getWithNonce(_))
      } yield assertTrue(
        List(oldReply, without).forall(reply =>
          reply.status == 401 &&
            challenge(reply).contains("error=\"insufficient_user_authentication\"") &&
            challenge(reply).contains("max_age=\"300\"")
        ),
        freshReply.status == 200
      )
    },
    test("two servers with the same database and nonce key accept a proof once") {
      for {
        testDatabase <- TestDatabase.scoped()
        nonceConfig   = DpopNonceConfig(nonceKey())
        firstServer  <- start(nonceConfig, Some(testDatabase))
        secondServer <- start(nonceConfig, Some(testDatabase))
        token        <- firstServer.newToken()
        nonce        <- firstServer.nonce(token)
        proof        <- firstServer.newProof(token, Some(nonce))
        replies      <-
          ZIO.foreachPar(1 to 20)(requestNumber =>
            (if (requestNumber % 2 == 0) firstServer else secondServer).get(token, proof)
          )
      } yield assertTrue(
        replies.count(_.status == 200) == 1,
        replies.count(challenge(_).contains("invalid_dpop_proof")) == 19
      )
    },
    test("refuses every request while the authorization server is down, and works again later") {
      for {
        testResourceServer <- start()
        token              <- testResourceServer.newToken()
        nonce              <- testResourceServer.nonce(token)
        send                =
          testResourceServer.newProof(token, Some(nonce)).flatMap(testResourceServer.get(token, _))
        _              <- ZIO.succeed(testResourceServer.authorizationServer.setDown(true))
        downReply      <- send
        livenessReply  <- TestHttpClient.send(testResourceServer.port, "/health/live")
        _              <- ZIO.succeed(testResourceServer.authorizationServer.setDown(false))
        recoveredReply <- send
      } yield assertTrue(
        downReply.status == 503,
        downReply.headers.get("retry-after").contains("1"),
        challenge(downReply).isEmpty,
        livenessReply.status == 200,
        recoveredReply.status == 200
      )
    },
    test("still answers other requests while the authorization server hangs under load") {
      for {
        testResourceServer <-
          start(
            maxConcurrentRequests = resourceserver.model.ConcurrentRequestLimit(6),
            inMemoryProofStore = true
          )
        tokens <-
          ZIO.foreach(1 to 10)(n => testResourceServer.newToken(_.updated("jti", s"\"t-$n\"")))
        nonce  <- testResourceServer.nonce(tokens.head)
        proofs <- ZIO.foreach(tokens)(t => testResourceServer.newProof(t, Some(nonce)))
        _      <- ZIO.succeed(testResourceServer.authorizationServer.setHanging(true))
        flood  <- ZIO
                   .foreachPar(tokens.zip(proofs))((t, p) => testResourceServer.get(t, p))
                   .fork
        _ <- ZIO
               .succeed(testResourceServer.authorizationServer.waitingWhileHanging)
               .repeat(Schedule.recurUntil[Int](_ >= 3).addDelay(_ => 10.millis))
               .timeoutFail(
                 IllegalStateException("Hanging requests did not reach authorization server")
               )(
                 5.seconds
               )
        other   <- TestHttpClient.send(testResourceServer.port, "/me")
        health  <- TestHttpClient.send(testResourceServer.port, "/health/live")
        _       <- ZIO.succeed(testResourceServer.authorizationServer.setHanging(false))
        replies <- flood.join
      } yield assertTrue(
        other.status == 401,
        health.status == 200,
        replies.exists(_.status == 503)
      )
    },
    test("a sensitive route with protectWithFreshCheck rejects a revoked token immediately") {
      val api = ApiDefinition(auth =>
        auth.protect(ProfileRoutes.ReadScope)(
          Routes(Method.GET / "me" -> handler(Response.ok))
        ) ++
          auth.protectWithFreshCheck(ProfileRoutes.ReadScope)(
            Routes(Method.GET / "pay" -> handler(Response.ok))
          )
      )
      for {
        server <- start(
                    cacheTtl = NonNegativeDuration(30, java.util.concurrent.TimeUnit.SECONDS),
                    api = _ => ZIO.succeed(api),
                    inMemoryProofStore = true
                  )
        token  <- server.newToken()
        nonce  <- server.nonce(token)
        sendPay = server
                    .newProof(
                      token,
                      Some(nonce),
                      _.updated("htu", "\"https://api.example/v1/pay\"")
                    )
                    .flatMap(p =>
                      TestHttpClient.send(
                        server.port,
                        "/pay",
                        List("Authorization" -> s"DPoP $token", "DPoP" -> p)
                      )
                    )
        before     <- sendPay
        _          <- ZIO.succeed(server.authorizationServer.revoke(token))
        cachedRead <- server.newProof(token, Some(nonce)).flatMap(server.get(token, _))
        after      <- sendPay
      } yield assertTrue(before.status == 200, cachedRead.status == 200, after.status == 401)
    },
    test("shows metrics to Prometheus on a port of their own, without anything a client sent") {
      for {
        testResourceServer <- start()
        token              <- testResourceServer.newToken()
        _                  <- testResourceServer.getWithNonce(token)
        _                  <- testResourceServer
               .newToken(_.updated("scope", "\"other\""))
               .flatMap(testResourceServer.getWithNonce(_))
        _                <- TestHttpClient.send(testResourceServer.port, "/secret-path")
        _                <- ZIO.succeed(testResourceServer.authorizationServer.setDown(true))
        _                <- testResourceServer.getWithNonce(token)
        metricsOnApiPort <- TestHttpClient.send(testResourceServer.port, "/metrics")
        otherReply       <- TestHttpClient.send(testResourceServer.metricsPort, "/me")
        expected          = List(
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
                     List("cache_lookups_total{", "cache=\"access_tokens\"", "result=\"hit\""),
                     List("cache_lookups_total{", "cache=\"access_tokens\"", "result=\"miss\""),
                     List("cache_lookups_total{", "cache=\"introspection\"", "result=\"miss\""),
                     List("signing_keys_loaded_timestamp_seconds "),
                     List("database_connections_max "),
                     List("http_concurrent_requests_max "),
                     List("http_unsent_response_bytes_max "),
                     List("used_proof_batch_size_count "),
                     List("used_proof_waiting "),
                     List("jvm_memory_used_bytes{")
                   )
        missing = (reply: Reply) =>
                    expected.filterNot(parts =>
                      reply.body.linesIterator.exists(line => parts.forall(line.contains(_)))
                    )
        // They are published every second, but a busy computer can take much longer
        metricsReply <-
          TestHttpClient
            .send(testResourceServer.metricsPort, "/metrics")
            .repeat(
              Schedule.spaced(200.millis) *> Schedule.recurUntil[Reply](missing(_).isEmpty) <*
                Schedule.upTo(30.seconds)
            )
      } yield assertTrue(
        missing(metricsReply).isEmpty,
        metricsOnApiPort.status == 404,
        otherReply.status == 404,
        metricsReply.status == 200,
        metricsReply.headers
          .get("content-type")
          .contains("text/plain; version=0.0.4; charset=utf-8"),
        metricsReply.body.endsWith("\n"),
        !metricsReply.body.contains("secret-path"),
        !metricsReply.body.contains("user-1"),
        !metricsReply.body.contains("client-1"),
        !metricsReply.body.contains(token)
      )
    },
    test("sends the trace of a request with its parts, also just before it stops, and no secrets") {
      for {
        collector <- TestTraceCollector.start
        token     <- ZIO.scoped(
                   for {
                     testResourceServer <-
                       start(tracing = Some(TracingConfig(collector.url, SamplePercent(100))))
                     token <- testResourceServer.newToken()
                     reply <- testResourceServer.getWithNonce(token)
                     _     <- ZIO.fail(IllegalStateException(reply.body)).when(reply.status != 200)
                   } yield token
                 )
        received <- collector.received
      } yield assertTrue(
        List("GET /me", "introspection_wait", "introspection", "used_proofs", "resource-server")
          .forall(received.contains),
        !received.contains(token),
        !received.contains(token.split('.').last),
        !received.contains("user-1"),
        !received.contains("client-1")
      )
    },
    test("answers as usual when the traces cannot be sent") {
      for {
        testResourceServer <-
          start(tracing =
            Some(TracingConfig(TracesUrl("http://127.0.0.1:1/v1/traces"), SamplePercent(100)))
          )
        token <- testResourceServer.newToken()
        reply <- testResourceServer.getWithNonce(token)
      } yield assertTrue(reply.status == 200)
    },
    test("refuses bodies and headers that are too large, and answers other paths with 404") {
      for {
        testResourceServer <- start()
        body               <-
          TestHttpClient.send(testResourceServer.port, "/me", method = "POST", body = "a" * 70_000)
        header <-
          TestHttpClient.send(testResourceServer.port, "/me", List("X-Large" -> "a" * 50_000))
        // On the same connection, which has to work still
        otherReply <- TestHttpClient.send(testResourceServer.port, "/other")
      } yield assertTrue(
        body.status == 413,
        header.status == 431,
        otherReply.status == 404,
        otherReply.body.contains("not_found")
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
