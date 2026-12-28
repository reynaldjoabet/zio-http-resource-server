package resourceserver.http.error

import zio.{UIO, ZIO}

import resourceserver.infra.{CommonLogLimiter, LogContext}
import resourceserver.model.error.AuthError
import resourceserver.model.token.AccessTokenClaims
import resourceserver.model.RefusedRequest

/**
  * Writes to the logs why requests were refused. It names claims, but never a value of a token or
  * proof that was not checked.
  *
  * Anybody can send requests that are refused, so only some lines are written in each second.
  * [[RefusalCounter]] counts all of them. The three kinds have a limit each, so that requests
  * without a valid token cannot hide that a stolen token is tried, or that something is down.
  */
final class RefusalLog private (
    withoutToken: CommonLogLimiter,
    withToken: CommonLogLimiter,
    undecided: CommonLogLimiter
) {

  def write(method: String, route: String, refusedRequest: RefusedRequest): UIO[Unit] = {
    val line = refusedRequest.error match {
      // Part of the normal start of a client
      case AuthError.UseDpopNonce(_)                   => ZIO.logDebug("Nonce sent")
      case AuthError.InvalidToken(error)               => refusal(refusedRequest, error.toString)
      case AuthError.InvalidDpopProof(error)           => refusal(refusedRequest, error.toString)
      case AuthError.NoCredentials                     => refusal(refusedRequest, "NoCredentials")
      case AuthError.InvalidRequest                    => refusal(refusedRequest, "InvalidRequest")
      case AuthError.InsufficientScope(_)              => refusal(refusedRequest, "InsufficientScope")
      case AuthError.InsufficientUserAuthentication(_) =>
        refusal(refusedRequest, "InsufficientUserAuthentication")
      case AuthError.Unavailable(dependency) =>
        undecided.limit(
          ZIO.logError("Request not decided") @@ LogContext.details("dependency" -> dependency)
        )
    }
    line @@ LogContext.details(
      ("method"   -> method) :: ("route" -> route) ::
        ("status" -> ApiError.Refused(refusedRequest.error).status.code) ::
        refusedRequest.token.toList.flatMap(RefusalLog.senderOf)*
    )
  }

  private def refusal(refusedRequest: RefusedRequest, problem: String): UIO[Unit] =
    (if (refusedRequest.token.isDefined) withToken else withoutToken)
      .limit(ZIO.logInfo("Request refused") @@ LogContext.details("problem" -> problem))

}

object RefusalLog {

  private val LinesPerSecond = 100

  val make: UIO[RefusalLog] =
    CommonLogLimiter
      .make(LinesPerSecond)
      .zip(CommonLogLimiter.make(LinesPerSecond))
      .zip(CommonLogLimiter.make(LinesPerSecond))
      .map(new RefusalLog(_, _, _))

  /**
    * Which user, app and token a line is about. The `jti` only names the token: nobody can use it.
    */
  def senderOf(accessTokenClaims: AccessTokenClaims): List[(String, Any)] =
    List(
      "subject"  -> accessTokenClaims.sub,
      "clientId" -> accessTokenClaims.clientId,
      "tokenId"  -> accessTokenClaims.jti
    )

}
