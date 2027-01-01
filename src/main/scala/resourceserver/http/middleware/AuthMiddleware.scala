package resourceserver.http.middleware

import zio.*
import zio.http.{Handler, HandlerAspect, Header, Method, Request, Response, Routes}

import resourceserver.http.error.{ApiError, ApiErrorMetrics, AuthFailureLog}
import resourceserver.http.ApiRoutes
import resourceserver.infra.{KeyedConcurrencyLimiter, LogContext}
import resourceserver.model.{
  AccessRequirement,
  ClientId,
  HttpsUrl,
  PublicUrl,
  RefusedRequest,
  Scope as OAuthScope,
  VerifiedRequest
}
import resourceserver.model.dpop.{DpopNonce, HttpMethod, HttpTargetUri, ReceivedRequest}
import resourceserver.model.error.AuthError
import resourceserver.model.jose.SignatureAlgorithms
import resourceserver.model.token.{AccessTokenClaims, AuthenticationRequirements}
import resourceserver.service.RequestVerifier

/**
  * Lets only requests through that have an access token and a DPoP proof. The routes behind it get
  * the claims of the token.
  *
  * @param publicUrl
  *   the address in the proofs. The `Host` header is not used, because the sender chooses it
  * @param metadataUrl
  *   where clients can read which authorization server gives out the tokens
  * @param authFailureLog
  *   gets the requests that are refused
  * @param dpopAlgorithms
  *   what clients are told that a proof can be signed with
  */
final class AuthMiddleware(
    requestVerifier: RequestVerifier,
    publicUrl: PublicUrl,
    metadataUrl: HttpsUrl,
    authFailureLog: AuthFailureLog,
    logResponsesAtInfo: Boolean = true,
    perClientLimiter: Option[KeyedConcurrencyLimiter[ClientId]] = None,
    dpopAlgorithms: SignatureAlgorithms = SignatureAlgorithms.Fapi2
) {

  /**
    * {{{
    * authMiddleware.protect(Scope(ScopeToken("accounts:read")))(Routes(...))
    * }}}
    *
    * @param scope
    *   what the token needs. Whether the data belongs to the user of the token is for the route to
    *   check
    */
  def protect(scope: OAuthScope)(routes: Routes[AccessTokenClaims, Response]): ApiRoutes =
    protectWith(AccessRequirement(scope))(routes)

  /**
    * For what could do much harm, such as deleting or paying: the user must have logged in just
    * before. Otherwise the client is told to ask for that (RFC 9470).
    *
    * {{{
    * authMiddleware.protect(scope, AuthenticationRequirements(NonNegativeDuration(5, MINUTES)))(Routes(...))
    * }}}
    *
    * The authorization server has to put `auth_time` in its tokens, or every request is refused.
    */
  def protect(scope: OAuthScope, authentication: AuthenticationRequirements)(
      routes: Routes[AccessTokenClaims, Response]
  ): ApiRoutes = protectWith(AccessRequirement(scope, Some(authentication)))(routes)

  /**
    * For routes that read and change data: `GET` and `HEAD` need one scope and every other method
    * the other one, so an app that only shows data cannot change it. A route for any method
    * (`Method.ANY`) needs the second one too, also for `GET`.
    */
  def protect(read: OAuthScope, write: OAuthScope)(
      routes: Routes[AccessTokenClaims, Response]
  ): ApiRoutes = {
    import AuthMiddleware.given
    val (reading, writing) = routes.routes.partition(route =>
      route.routePattern.method == Method.GET || route.routePattern.method == Method.HEAD
    )
    protect(read)(Routes(reading)) ++ protect(write)(Routes(writing))
  }

  /**
    * Like [[protect(read, write)]], additionally requiring recent or step-up user authentication
    * (RFC 9470) for mutating routes while keeping `GET` and `HEAD` at the normal login level.
    */
  def protect(read: OAuthScope, write: OAuthScope, writeAuthentication: AuthenticationRequirements)(
      routes: Routes[AccessTokenClaims, Response]
  ): ApiRoutes = {
    import AuthMiddleware.given
    val (reading, writing) = routes.routes.partition(route =>
      route.routePattern.method == Method.GET || route.routePattern.method == Method.HEAD
    )
    protect(read)(Routes(reading)) ++ protect(write, writeAuthentication)(Routes(writing))
  }

  /**
    * Like [[protect(scope)]], additionally bypassing the introspection cache so token revocation
    * takes effect immediately on sensitive routes (such as payments or deletions).
    */
  def protectWithFreshCheck(scope: OAuthScope)(
      routes: Routes[AccessTokenClaims, Response]
  ): ApiRoutes =
    protectWith(AccessRequirement(scope, requireFreshIntrospection = true))(routes)

  /**
    * Like [[protect(scope, authentication)]], additionally bypassing the introspection cache so
    * token revocation takes effect immediately on sensitive routes.
    */
  def protectWithFreshCheck(scope: OAuthScope, authentication: AuthenticationRequirements)(
      routes: Routes[AccessTokenClaims, Response]
  ): ApiRoutes =
    protectWith(AccessRequirement(scope, Some(authentication), requireFreshIntrospection = true))(
      routes
    )

  private def protectWith(requirement: AccessRequirement)(
      routes: Routes[AccessTokenClaims, Response]
  ): ApiRoutes =
    ApiRoutes.authenticated(
      Routes.fromIterable(
        routes.routes.flatMap { route =>
          // Its pattern, such as `/accounts/{id}`: a path can hold something that is not for the logs
          val name = route.routePattern.pathCodec.render
          (Routes(route.transform(withClientLimitAndLogging(name, _))) @@ authenticate(
            requirement,
            name
          )).routes
        }
      ),
      if (routes.routes.isEmpty) Set.empty else requirement.scope.tokens
    )

  /**
    * Writes a line for each request that was let through: who sent it with which app and token, and
    * what came of it. So it can be found what was done with a token that was stolen. The lines that
    * the route logs itself say who as well.
    */
  private def withClientLimitAndLogging(
      route: String,
      handler: Handler[AccessTokenClaims, Response, Request, Response]
  ): Handler[AccessTokenClaims, Response, Request, Response] =
    Handler.scoped[AccessTokenClaims](
      Handler.fromFunctionZIO[Request](request =>
        ZIO.serviceWithZIO[AccessTokenClaims] { accessTokenClaims =>
          val run = perClientLimiter match {
            case None          => handler(request)
            case Some(limiter) =>
              val overloaded: ApiError =
                ApiError.Overloaded(ApiError.OverloadReason.ClientConcurrency)
              limiter
                .limit[AccessTokenClaims & Scope, Either[ApiError, Response], Response](
                  accessTokenClaims.clientId,
                  Left(overloaded)
                )(handler(request).mapError(Right(_)))
                .catchAll {
                  case Left(error)     => ApiErrorMetrics.count(error) *> ZIO.fail(error.response)
                  case Right(response) => ZIO.fail(response)
                }
          }
          (if (!logResponsesAtInfo) run
           else
             run.onExit(exit =>
               ZIO.logInfo("Request answered") @@ LogContext.details(
                 "method" -> request.method.name,
                 "route"  -> route,
                 "status" -> status(exit)
               )
             )) @@ LogContext.details(AuthFailureLog.principalLogDetails(accessTokenClaims)*)
        }
      )
    )

  /**
    * What a defect and a request that took too long are answered with is decided further outside.
    */
  private def status(exit: Exit[Response, Response]): String = exit match {
    case Exit.Success(response) => response.status.code.toString
    case Exit.Failure(cause)    =>
      cause.failureOption.fold(if (cause.isInterruptedOnly) "cancelled" else "failed")(
        _.status.code.toString
      )
  }

  private def authenticate(
      requirement: AccessRequirement,
      route: String
  ): HandlerAspect[Any, AccessTokenClaims] =
    HandlerAspect.interceptHandlerStateful(
      Handler.fromFunctionZIO[Request](request =>
        verify(request, requirement).foldZIO(
          refused => refuse(request, route, refused),
          verified => ZIO.succeed((verified.nextNonce, (request, verified.claims)))
        )
      )
    )(
      Handler.fromFunction[(Option[DpopNonce], Response)]((nonce, response) =>
        withNonce(
          // What an answer says is for the owner of the token
          if (response.hasHeader(Header.CacheControl)) response
          else response.addHeader(Header.CacheControl.NoStore),
          nonce
        )
      )
    )

  private def verify(
      request: Request,
      requirement: AccessRequirement
  ): IO[RefusedRequest, VerifiedRequest] =
    for {
      receivedRequest <- ZIO
                           .fromEither(readRequest(request))
                           .orElseFail(RefusedRequest(AuthError.InvalidRequest, None))
      verifiedRequest <- requestVerifier.verify(
                           headerValues(request, "Authorization"),
                           headerValues(request, "DPoP"),
                           receivedRequest,
                           requirement
                         )
    } yield verifiedRequest

  /**
    * The value of every header with this name.
    */
  private def headerValues(request: Request, name: String): List[String] =
    request.headers.rawHeaders(name).toList

  private def readRequest(request: Request): Either[String, ReceivedRequest] =
    for {
      method <- HttpMethod.either(request.method.name)
      uri    <- HttpTargetUri.either(s"$publicUrl${AuthMiddleware.path(request)}")
    } yield ReceivedRequest(method, uri)

  private def refuse(
      request: Request,
      route: String,
      refusedRequest: RefusedRequest
  ): IO[Response, Nothing] = {
    val authError = refusedRequest.error
    val nonce     = authError match {
      case AuthError.UseDpopNonce(freshNonce) => Some(freshNonce)
      case _                                  => None
    }
    val response           = ApiError.AuthFailed(authError).response
    val challengedResponse = ApiError
      .challenge(authError)
      .fold(response)(challenge =>
        response.addHeader(
          "WWW-Authenticate",
          challenge
            .copy(resourceMetadata = Some(metadataUrl), algorithms = dpopAlgorithms)
            .render
        )
      )
    authFailureLog.write(request.method.name, route, refusedRequest) *> ApiErrorMetrics.count(
      ApiError.AuthFailed(authError)
    ) *>
      ZIO.fail(withNonce(challengedResponse, nonce))
  }

  private def withNonce(response: Response, nonce: Option[DpopNonce]): Response =
    nonce.fold(response)(value => response.addHeader("DPoP-Nonce", value: String))

}

object AuthMiddleware {

  // zio-http has none for its methods
  private given CanEqual[Method, Method] = CanEqual.derived

  /**
    * The path that the routes see, as text. zio-http decodes it, and removes `.`, `..` and empty
    * segments. So a proof counts for the resource that is really used. Characters that RFC 3986
    * (section 3.3) allows in a path are not encoded.
    */
  private[resourceserver] def path(request: Request): String = {
    val path     = request.url.path
    val segments = path.segments
    if (segments.isEmpty) "/"
    else if (segments.size == 1 && !path.hasTrailingSlash) s"/${encode(segments(0))}"
    else {
      val trailingSlash = if (path.hasTrailingSlash) "/" else ""
      segments.map(encode).mkString("/", "/", trailingSlash)
    }
  }

  private def isAllowedPathChar(char: Char): Boolean =
    (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
      (char >= '0' && char <= '9') || "-._~!$&'()*+,;=:@".indexOf(char.toInt) >= 0

  private def encode(segment: String): String = {
    var i         = 0
    val len       = segment.length
    var allSimple = true
    while (i < len && allSimple) {
      val char = segment.charAt(i)
      if (char >= 128 || !isAllowedPathChar(char)) allSimple = false
      i += 1
    }
    if (allSimple) segment
    else
      segment
        .getBytes("UTF-8")
        .map { byte =>
          val char = (byte & 0xff).toChar
          if (isAllowedPathChar(char)) char.toString else f"%%${byte & 0xff}%02X"
        }
        .mkString
  }

}
