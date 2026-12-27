package resourceserver.http.middleware

import zio.*
import zio.http.{Handler, HandlerAspect, Header, Method, Request, Response, Routes}

import resourceserver.http.error.{ApiError, RefusalCounter}
import resourceserver.http.ApiRoutes
import resourceserver.infra.LogContext
import resourceserver.model.{HttpsUrl, PublicUrl, Scope as OAuthScope, VerifiedRequest}
import resourceserver.model.dpop.{DpopNonce, HttpMethod, HttpTargetUri, ReceivedRequest}
import resourceserver.model.error.AuthError
import resourceserver.model.token.AccessTokenClaims
import resourceserver.service.RequestVerifier

/**
  * Lets only requests through that have an access token and a DPoP proof. The routes behind it get
  * the claims of the token.
  *
  * @param publicUrl
  *   the address in the proofs. The `Host` header is not used, because the sender chooses it
  * @param metadataUrl
  *   where clients can read which authorization server gives out the tokens
  */
final class AuthMiddleware(
    requestVerifier: RequestVerifier,
    publicUrl: PublicUrl,
    metadataUrl: HttpsUrl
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
    ApiRoutes.checked(routes @@ requires(scope))

  /**
    * For routes that read and change data: `GET` needs one scope and every other method the other
    * one, so an app that only shows data cannot change it. A route for any method (`Method.ANY`)
    * needs the second one too, also for `GET`.
    */
  def protect(read: OAuthScope, write: OAuthScope)(
      routes: Routes[AccessTokenClaims, Response]
  ): ApiRoutes = {
    import AuthMiddleware.given
    val (reading, writing) = routes.routes.partition(_.routePattern.method == Method.GET)
    protect(read)(Routes(reading)) ++ protect(write)(Routes(writing))
  }

  private def requires(scope: OAuthScope): HandlerAspect[Any, AccessTokenClaims] =
    HandlerAspect.interceptHandlerStateful(
      Handler.fromFunctionZIO[Request](request =>
        verify(request, scope).foldZIO(
          error => refuse(request, error),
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

  private def verify(request: Request, scope: OAuthScope): IO[AuthError, VerifiedRequest] =
    for {
      received <- ZIO.fromEither(readRequest(request)).orElseFail(AuthError.InvalidRequest)
      found    <- requestVerifier.verify(
                 headerValues(request, "Authorization"),
                 headerValues(request, "DPoP"),
                 received,
                 Some(scope)
               )
    } yield found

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

  private def refuse(request: Request, error: AuthError): IO[Response, Nothing] = {
    val nonce = error match {
      case AuthError.NonceNeeded(freshNonce) => Some(freshNonce)
      case _                                 => None
    }
    val response = ApiError.Refused(error).response
    val answer   = ApiError
      .challenge(error)
      .fold(response)(challenge =>
        response.addHeader(
          "WWW-Authenticate",
          challenge.copy(resourceMetadata = Some(metadataUrl)).render
        )
      )
    log(request, error) *> RefusalCounter.count(ApiError.Refused(error)) *>
      ZIO.fail(withNonce(answer, nonce))
  }

  private def withNonce(response: Response, nonce: Option[DpopNonce]): Response =
    nonce.fold(response)(value => response.addHeader("DPoP-Nonce", value: String))

  /**
    * The error goes to the logs only. It names claims, but never a value of the token or proof.
    */
  private def log(request: Request, error: AuthError): UIO[Unit] = {
    val message = error match {
      // Part of the normal start of a client
      case AuthError.NonceNeeded(_)           => ZIO.logDebug("Nonce sent")
      case AuthError.InvalidToken(tokenError) =>
        ZIO.logInfo("Request refused") @@ LogContext.kv("problem" -> tokenError)
      case AuthError.InvalidProof(proofError) =>
        ZIO.logInfo("Request refused") @@ LogContext.kv("problem" -> proofError)
      case AuthError.NoCredentials =>
        ZIO.logInfo("Request refused") @@ LogContext.kv("problem" -> "NoCredentials")
      case AuthError.InvalidRequest =>
        ZIO.logInfo("Request refused") @@ LogContext.kv("problem" -> "InvalidRequest")
      case AuthError.InsufficientScope(_) =>
        ZIO.logInfo("Request refused") @@ LogContext.kv("problem" -> "InsufficientScope")
      case AuthError.Unavailable(dependency) =>
        ZIO.logError("Request not decided") @@ LogContext.kv("dependency" -> dependency)
    }
    message @@ LogContext.kv(
      "method" -> request.method.name,
      "status" -> ApiError.Refused(error).status.code
    )
  }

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
    val path = request.url.path
    val end  = if (path.hasTrailingSlash && path.segments.nonEmpty) "/" else ""
    path.segments.map(encode).mkString("/", "/", end)
  }

  private def encode(segment: String): String =
    segment
      .getBytes("UTF-8")
      .map { byte =>
        val char    = (byte & 0xff).toChar
        val allowed = (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
          (char >= '0' && char <= '9') || "-._~!$&'()*+,;=:@".indexOf(char.toInt) >= 0
        if (allowed) char.toString else f"%%${byte & 0xff}%02X"
      }
      .mkString

}
