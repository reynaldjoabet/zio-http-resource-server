package resourceserver.http.middleware

import zio.*
import zio.http.{handler, Method, Request, Response, Routes, Status, URL}
import zio.test.*

import resourceserver.http.error.RefusalLog
import resourceserver.http.ApiRoutes
import resourceserver.model.{
  HttpsUrl,
  JsonReader,
  PublicUrl,
  RefusedRequest,
  Scope as OAuthScope,
  ScopeToken,
  VerifiedRequest
}
import resourceserver.model.error.{AccessTokenError, AuthError}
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
      begun: Option[Promise[Nothing, Unit]] = None
  ): UIO[ApiRoutes] =
    RefusalLog.make.map(refusalLog =>
      AuthMiddleware(
        requestVerifier,
        PublicUrl("https://api.example"),
        HttpsUrl("https://api.example/.well-known/oauth-protected-resource"),
        refusalLog
      ).protect(OAuthScope(ScopeToken("accounts:read")))(
        Routes(
          Method.GET / "accounts" / zio.http.string("id") -> handler((id: String, _: Request) =>
            id match {
              case "found"   => ZIO.logInfo("Working").as(Response.ok)
              case "missing" => ZIO.fail(Response.status(Status.NotFound))
              case "broken"  => ZIO.die(IllegalStateException("broken"))
              case _         => ZIO.foreachDiscard(begun)(_.succeed(())) *> ZIO.never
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
  private def lines(before: Int): UIO[List[(String, Map[String, String])]] =
    ZTestLogger.logOutput.map(
      _.drop(before).toList.map(entry => (entry.message(), entry.annotations))
    )

  private val count = ZTestLogger.logOutput.map(_.size)

  def spec = suite("AuthMiddleware")(
    test("logs who sent each request that it lets through, and what came of it") {
      ZIO
        .foreach(List("found" -> "200", "missing" -> "404", "broken" -> "failed")) { (id, status) =>
          for {
            routes <- protect(accepts)
            before <- count
            _      <- get(routes, id).exit
            logged <- lines(before)
            line    = logged.filter((message, _) => message == "Request answered")
          } yield assertTrue(
            line.map((_, details) => details) ==
              List(
                sender ++ Map("method" -> "GET", "route" -> "/accounts/{id}", "status" -> status)
              ),
            // The lines of the route itself say who as well
            logged
              .filter((message, _) => message == "Working")
              .map((_, details) => details) == List.fill(if (id == "found") 1 else 0)(sender)
          )
        }
        .map(_.reduce(_ && _))
    },
    test("logs also what the client did not wait for") {
      for {
        begun   <- Promise.make[Nothing, Unit]
        routes  <- protect(accepts, Some(begun))
        before  <- count
        running <- get(routes, "slow").fork
        _       <- begun.await
        _       <- running.interrupt
        logged  <- lines(before)
      } yield assertTrue(logged.flatMap((_, details) => details.get("status")) == List("cancelled"))
    },
    test("names the sender of a refused request only when its token was checked") {
      for {
        known   <- protect(refuses(AuthError.InvalidToken(AccessTokenError.Revoked), Some(claims)))
        unknown <- protect(refuses(AuthError.InvalidToken(AccessTokenError.BadSignature), None))
        before  <- count
        _       <- get(known, "found")
        _       <- get(unknown, "found")
        logged  <- lines(before)
        common   = Map("method" -> "GET", "route" -> "/accounts/{id}", "status" -> "401")
      } yield assertTrue(
        logged.map((_, details) => details) == List(
          sender ++ common + ("problem" -> "Revoked"),
          common + ("problem"           -> "BadSignature")
        )
      )
    },
    test("a flood without tokens is not all logged, and does not hide other problems") {
      for {
        refusalLog <- RefusalLog.make
        before     <- count
        write       = (authError: AuthError, accessTokenClaims: Option[AccessTokenClaims]) =>
                  refusalLog.write("GET", "/accounts", RefusedRequest(authError, accessTokenClaims))
        _      <- write(AuthError.NoCredentials, None).repeatN(999)
        flood  <- lines(before)
        _      <- write(AuthError.InvalidToken(AccessTokenError.Revoked), Some(claims))
        _      <- write(AuthError.Unavailable("introspection"), None)
        others <- lines(before).map(_.drop(flood.size))
      } yield assertTrue(
        flood.size == 100,
        others.map((message, _) => message) == List("Request refused", "Request not decided")
      )
    }
  ) @@ TestAspect.sequential @@ TestAspect.silentLogging @@
    TestAspect.withLiveClock @@ TestAspect.timeout(30.seconds)

}
