package resourceserver.http.middleware

import zio.*
import zio.http.{handler, Method, Request, Response, Routes, Status, URL}
import zio.test.*

import resourceserver.http.error.AuthFailureLog
import resourceserver.http.ApiRoutes
import resourceserver.model.{
  AccessRequirement,
  HttpsUrl,
  JsonReader,
  PublicUrl,
  RefusedRequest,
  Scope as OAuthScope,
  ScopeToken,
  VerifiedRequest
}
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.error.AuthDependency
import resourceserver.model.token.AccessTokenClaims
import resourceserver.service.RequestVerifier
import resourceserver.testkit.TestCredentials

object AuthMiddlewareSpec extends ZIOSpecDefault {

  private val claims =
    TestCredentials.valueOf(
      JsonReader.read[AccessTokenClaims](
        TestCredentials.tokenClaims
          .map((name, value) => s"\"$name\":$value")
          .mkString("{", ",", "}")
      )
    )

  private val accepts: RequestVerifier =
    (_, _, _, _) => ZIO.succeed(VerifiedRequest(claims, None))

  private def refuses(
      authError: AuthError,
      accessTokenClaims: Option[AccessTokenClaims]
  ): RequestVerifier =
    (_, _, _, _) => ZIO.fail(RefusedRequest(authError, accessTokenClaims))

  private val sender = Map("subject" -> "user-1", "clientId" -> "client-1", "tokenId" -> "token-1")

  /**
    * @param begun
    *   a request for `/accounts/slow` is worked on, and never answered
    */
  private def protect(
      requestVerifier: RequestVerifier,
      begun: Option[Promise[Nothing, Unit]] = None,
      logResponsesAtInfo: Boolean = true
  ): UIO[ApiRoutes] =
    AuthFailureLog.make.map(authFailureLog =>
      AuthMiddleware(
        requestVerifier,
        PublicUrl("https://api.example"),
        HttpsUrl("https://api.example/.well-known/oauth-protected-resource"),
        authFailureLog,
        logResponsesAtInfo
      ).protect(OAuthScope(ScopeToken("accounts:read")))(
        Routes(
          Method.GET / "accounts" / zio.http.string("id") -> handler((id: String, _: Request) =>
            id match {
              case "found"   => ZIO.logInfo("Working").as(Response.ok)
              case "missing" => ZIO.fail(Response.status(Status.NotFound))
              case "broken"  => ZIO.die(IllegalStateException("broken"))
              case "both"    =>
                ZIO.failCause(
                  Cause.die(IllegalStateException("broken")) && Cause.interrupt(FiberId.None)
                )
              case _ => ZIO.foreachDiscard(begun)(_.succeed(())) *> ZIO.never
            }
          )
        )
      )
    )

  private def get(routes: ApiRoutes, id: String) =
    ZIO.scoped(
      routes.routes.runZIO(
        Request.get(URL.root / "accounts" / id).addQueryParam("secret", "1")
      )
    )

  /**
    * The message and the details of each line since then. Not the entries themselves: they hold the
    * whole state of a fiber, which a failed assertion cannot print.
    */
  private def lines(logOffset: Int): UIO[List[(message: String, details: Map[String, String])]] =
    ZTestLogger.logOutput.map(
      _.drop(logOffset).toList.map(entry =>
        (message = entry.message(), details = entry.annotations)
      )
    )

  private val logSize = ZTestLogger.logOutput.map(_.size)

  def spec = suite("AuthMiddleware")(
    test("disabling info access logs keeps the sender on application logs") {
      for {
        routes  <- protect(accepts, logResponsesAtInfo = false)
        offset  <- logSize
        _       <- get(routes, "found")
        entries <- lines(offset)
      } yield assertTrue(
        entries.map(_.message) == List("Working"),
        entries.map(_.details) == List(sender)
      )
    },
    test("logs who sent each request that it lets through, and what came of it") {
      ZIO
        .foreach(
          List("found" -> "200", "missing" -> "404", "broken" -> "failed", "both" -> "failed")
        ) { (id, status) =>
          for {
            routes     <- protect(accepts)
            logOffset  <- logSize
            _          <- get(routes, id).exit
            logEntries <- lines(logOffset)
            answerLines = logEntries.filter(_.message == "Request answered")
          } yield assertTrue(
            answerLines.map(_.details) ==
              List(
                sender ++ Map("method" -> "GET", "route" -> "/accounts/{id}", "status" -> status)
              ),
            // The lines of the route itself say who as well
            logEntries
              .filter(_.message == "Working")
              .map(_.details) == List.fill(if (id == "found") 1 else 0)(sender)
          )
        }
        .map(_.reduce(_ && _))
    },
    test("logs also what the client did not wait for") {
      for {
        requestStarted <- Promise.make[Nothing, Unit]
        routes         <- protect(accepts, Some(requestStarted))
        logOffset      <- logSize
        requestFiber   <- get(routes, "slow").fork
        _              <- requestStarted.await
        _              <- requestFiber.interrupt
        logEntries     <- lines(logOffset)
      } yield assertTrue(logEntries.flatMap(_.details.get("status")) == List("cancelled"))
    },
    test("names the sender of a refused request only when its token was checked") {
      for {
        revokedTokenRoutes <-
          protect(refuses(AuthError.InvalidToken(AccessTokenError.Inactive), Some(claims)))
        badSignatureRoutes <-
          protect(refuses(AuthError.InvalidToken(AccessTokenError.BadSignature), None))
        logOffset     <- logSize
        _             <- get(revokedTokenRoutes, "found")
        _             <- get(badSignatureRoutes, "found")
        logEntries    <- lines(logOffset)
        requestDetails = Map("method" -> "GET", "route" -> "/accounts/{id}", "status" -> "401")
      } yield assertTrue(
        logEntries.map(_.details) == List(
          sender ++ requestDetails + ("problem" -> "Inactive"),
          requestDetails + ("problem"           -> "BadSignature")
        )
      )
    },
    test("a flood without tokens is not all logged, and does not hide other problems") {
      for {
        authFailureLog <- AuthFailureLog.make
        logOffset      <- logSize
        write           =
          (authError: AuthError, accessTokenClaims: Option[AccessTokenClaims]) =>
            authFailureLog.write("GET", "/accounts", RefusedRequest(authError, accessTokenClaims))
        _                   <- write(AuthError.MissingOrUnsupportedCredentials, None).repeatN(999)
        missingTokenEntries <- lines(logOffset)
        _                   <- write(AuthError.InvalidToken(AccessTokenError.Inactive), Some(claims))
        _                   <- write(AuthError.DependencyUnavailable(AuthDependency.Introspection), None)
        otherFailures       <- lines(logOffset).map(_.drop(missingTokenEntries.size))
      } yield assertTrue(
        missingTokenEntries.sizeIs == 100,
        otherFailures.map(_.message) == List("Request refused", "Request not decided")
      )
    },
    test("per-client concurrency limiter rejects excess requests from one client without blocking another") {
      for {
        authFailureLog <- AuthFailureLog.make
        limiter        <-
          resourceserver.infra.KeyedConcurrencyLimiter.make[resourceserver.model.ClientId](1)
        started <- Promise.make[Nothing, Unit]
        finish  <- Promise.make[Nothing, Unit]
        verifier = new RequestVerifier {
                     def verify(
                         authorizationHeaders: List[String],
                         proofHeaders: List[String],
                         receivedRequest: resourceserver.model.dpop.ReceivedRequest,
                         requirement: AccessRequirement
                     ): IO[RefusedRequest, VerifiedRequest] = {
                       val cid = authorizationHeaders.headOption.getOrElse("client-1")
                       ZIO.succeed(
                         VerifiedRequest(
                           claims.copy(clientId = resourceserver.model.ClientId.assume(cid)),
                           None
                         )
                       )
                     }
                   }
        routes = AuthMiddleware(
                   verifier,
                   PublicUrl("https://api.example"),
                   HttpsUrl("https://api.example/.well-known/oauth-protected-resource"),
                   authFailureLog,
                   perClientLimiter = Some(limiter)
                 ).protect(OAuthScope(ScopeToken("accounts:read")))(
                   Routes(
                     Method.GET / "work" -> handler { (req: Request) =>
                       if (req.headers.get("Authorization").contains("client-a"))
                         started.succeed(()) *> finish.await.as(Response.ok)
                       else ZIO.succeed(Response.ok)
                     }
                   )
                 ).routes
        send = (client: String) =>
                 ZIO.scoped(
                   routes.runZIO(Request.get(URL.root / "work").addHeader("Authorization", client))
                 )
        first   <- send("client-a").fork
        _       <- started.await
        blocked <- send("client-a")
        other   <- send("client-b")
        _       <- finish.succeed(())
        done    <- first.join
      } yield assertTrue(
        blocked.status.code == 503,
        other.status.code == 200,
        done.status.code == 200
      )
    }
  ) @@ TestAspect.sequential @@ TestAspect.silentLogging @@ TestAspect.timeout(30.seconds)

}
