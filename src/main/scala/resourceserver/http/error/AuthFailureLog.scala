package resourceserver.http.error

import zio.{UIO, ZIO}

import resourceserver.infra.{LogContext, LogRateLimiter}
import resourceserver.model.error.AuthError
import resourceserver.model.token.AccessTokenClaims
import resourceserver.model.RefusedRequest

/**
  * Writes to the logs why requests were refused. It names claims, but never a value of a token or
  * proof that was not checked.
  *
  * Anybody can send requests that are refused, so only some lines are written in each second.
  * [[ApiErrorMetrics]] counts all of them. The three kinds have a limit each, so that requests
  * without a valid token cannot hide that a stolen token is tried, or that something is down.
  */
final class AuthFailureLog private (
    withoutToken: LogRateLimiter,
    withToken: LogRateLimiter,
    dependencyUnavailable: LogRateLimiter
) {

  def write(method: String, route: String, refusedRequest: RefusedRequest): UIO[Unit] = {
    val line = refusedRequest.error match {
      // Part of the normal start of a client
      case AuthError.UseDpopNonce(_)                 => ZIO.logDebug("Nonce sent")
      case AuthError.InvalidToken(error)             => logRefusal(refusedRequest, error.toString)
      case AuthError.InvalidDpopProof(error)         => logRefusal(refusedRequest, error.toString)
      case AuthError.MissingOrUnsupportedCredentials =>
        logRefusal(refusedRequest, "MissingOrUnsupportedCredentials")
      case AuthError.InvalidRequest                    => logRefusal(refusedRequest, "InvalidRequest")
      case AuthError.InsufficientScope(_)              => logRefusal(refusedRequest, "InsufficientScope")
      case AuthError.InsufficientUserAuthentication(_) =>
        logRefusal(refusedRequest, "InsufficientUserAuthentication")
      case AuthError.DependencyUnavailable(dependency) =>
        dependencyUnavailable.limit(
          ZIO.logError("Request not decided") @@ LogContext.details(
            "dependency" -> dependency.label
          )
        )
    }
    line @@ LogContext.details(
      ("method"   -> method) :: ("route" -> route) ::
        ("status" -> ApiError.AuthFailed(refusedRequest.error).status.code) ::
        refusedRequest.claims.toList.flatMap(AuthFailureLog.principalLogDetails)*
    )
  }

  private def logRefusal(refusedRequest: RefusedRequest, problem: String): UIO[Unit] =
    (if (refusedRequest.claims.isDefined) withToken else withoutToken)
      .limit(ZIO.logInfo("Request refused") @@ LogContext.details("problem" -> problem))

}

object AuthFailureLog {

  private val LinesPerSecond = 100

  val make: UIO[AuthFailureLog] =
    LogRateLimiter
      .make(LinesPerSecond)
      .zip(LogRateLimiter.make(LinesPerSecond))
      .zip(LogRateLimiter.make(LinesPerSecond))
      .map(AuthFailureLog(_, _, _))

  /**
    * Which user, app and token a line is about. The `jti` only names the token: nobody can use it.
    */
  def principalLogDetails(accessTokenClaims: AccessTokenClaims): List[(String, Any)] =
    List(
      "subject"  -> accessTokenClaims.sub,
      "clientId" -> accessTokenClaims.clientId,
      "tokenId"  -> accessTokenClaims.jti
    )

}
