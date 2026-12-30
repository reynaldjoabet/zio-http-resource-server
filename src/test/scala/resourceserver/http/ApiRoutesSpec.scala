package resourceserver.http

import zio.*
import zio.http.{handler, Method, Request, Response, Routes, URL}
import zio.test.*

import resourceserver.http.error.RefusalLog
import resourceserver.http.middleware.AuthMiddleware
import resourceserver.model.{
  AccessRequirement,
  HttpsUrl,
  PublicUrl,
  RefusedRequest,
  Scope as OAuthScope,
  ScopeToken,
  VerifiedRequest
}
import resourceserver.model.dpop.ReceivedRequest
import resourceserver.model.error.AuthError
import resourceserver.service.RequestVerifier
import resourceserver.testkit.TestCredentials.valueOf

object ApiRoutesSpec extends ZIOSpecDefault {

  private val refuseAll = new RequestVerifier {
    def verify(
        authorizationHeaders: List[String],
        proofHeaders: List[String],
        receivedRequest: ReceivedRequest,
        required: AccessRequirement
    ): IO[RefusedRequest, VerifiedRequest] = ZIO.fail(RefusedRequest(AuthError.NoCredentials, None))
  }

  /**
    * Refuses every request, and says which scope it would have needed.
    */
  private val nameScope = new RequestVerifier {
    def verify(
        authorizationHeaders: List[String],
        proofHeaders: List[String],
        receivedRequest: ReceivedRequest,
        required: AccessRequirement
    ): IO[RefusedRequest, VerifiedRequest] =
      ZIO.fail(RefusedRequest(AuthError.InsufficientScope(required.scope), None))
  }

  private def authMiddleware(requestVerifier: RequestVerifier) = RefusalLog.make.map(
    AuthMiddleware(
      requestVerifier,
      PublicUrl("https://api.example.com"),
      HttpsUrl("https://api.example.com/.well-known/oauth-protected-resource"),
      _
    )
  )

  private def url(path: String) = URL.decode(path).left.map(_.getMessage)

  def spec = suite("ApiRoutes")(
    test("routes that nobody decided about cannot be served") {
      for {
        forgotten <-
          typeCheck(
            """resourceserver.http.health.ReadinessDrain.serve(zio.Duration.Zero)(_ => zio.http.Routes.empty)"""
          )
        added <- typeCheck(
                   """resourceserver.http.ApiRoutes.empty ++ zio.http.Routes.empty"""
                 )
        decided <-
          typeCheck(
            """resourceserver.http.health.ReadinessDrain.serve(zio.Duration.Zero)(_ => resourceserver.http.ApiRoutes.public(zio.http.Routes.empty))"""
          )
      } yield assertTrue(
        forgotten.left.exists(_.contains("ApiRoutes")),
        added.left.exists(_.contains("ApiRoutes")),
        decided.isRight
      )
    },
    test("a protected route is not run without a token, also when it does not read the claims") {
      for {
        wasRun <- Ref.make(false)
        auth   <- authMiddleware(refuseAll)
        routes  = auth
                   .protect(OAuthScope(ScopeToken("accounts:read")))(
                     Routes(Method.GET / "accounts" -> handler(wasRun.set(true).as(Response.ok)))
                   )
                   .routes
        answer <- ZIO.scoped(routes.runZIO(Request.get("/accounts")))
        ran    <- wasRun.get
      } yield assertTrue(answer.status.code == 401, !ran)
    },
    test("with two scopes, only GET is content with the one for reading") {
      val answer                       = handler(Response.ok)
      def routes(auth: AuthMiddleware) = auth
        .protect(
          read = OAuthScope(ScopeToken("accounts:read")),
          write = OAuthScope(ScopeToken("accounts:write"))
        )(
          Routes(
            Method.GET / "accounts"    -> answer,
            Method.POST / "accounts"   -> answer,
            Method.PUT / "accounts"    -> answer,
            Method.PATCH / "accounts"  -> answer,
            Method.DELETE / "accounts" -> answer,
            // For every method, so also for those that change something
            Method.ANY / "any" -> answer
          )
        )
        .routes
      def scopeFor(auth: AuthMiddleware)(method: Method, path: String) =
        ZIO
          .scoped(routes(auth).runZIO(Request(method = method, url = valueOf(url(path)))))
          .map(answer =>
            (
              status = answer.status.code,
              challenge = answer.headers.get("WWW-Authenticate").getOrElse("")
            )
          )
      for {
        auth    <- authMiddleware(nameScope)
        read    <- scopeFor(auth)(Method.GET, "/accounts")
        changes <- ZIO.foreach(List(Method.POST, Method.PUT, Method.PATCH, Method.DELETE))(
                     scopeFor(auth)(_, "/accounts")
                   )
        any <- ZIO.foreach(List(Method.GET, Method.POST))(scopeFor(auth)(_, "/any"))
      } yield assertTrue(
        read.status == 403,
        read.challenge.contains("scope=\"accounts:read\""),
        (changes ++ any).forall((status, challenge) =>
          status == 403 && challenge.contains("scope=\"accounts:write\"")
        )
      )
    }
  ) @@ TestAspect.silentLogging

}
