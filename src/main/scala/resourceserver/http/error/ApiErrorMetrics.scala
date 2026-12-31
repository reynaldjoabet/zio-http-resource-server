package resourceserver.http.error

import zio.metrics.Metric
import zio.UIO

import resourceserver.model.error.{AccessTokenError, AuthError, DpopProofError}

/**
  * Counts the requests that were not answered, by the reason. A client is only told a part of it.
  *
  * Keep established Prometheus labels independent of Scala renames. Never include caller data.
  */
object ApiErrorMetrics {

  private val refusals =
    Metric.counter("requests_refused_total", "Requests that were not answered, by the reason")

  def count(apiError: ApiError): UIO[Unit] = {
    val refusal = labels(apiError)
    refusals.tagged("error", refusal.error).tagged("problem", refusal.problem).increment
  }

  /**
    * The error, and what exactly is wrong if there is more to say.
    */
  private[error] def labels(apiError: ApiError): (error: String, problem: String) = apiError match {
    case ApiError.AuthFailed(AuthError.InvalidToken(error)) =>
      val problem = error match {
        case AccessTokenError.Inactive | AccessTokenError.IntrospectionClaimMismatch => "Revoked"
        case AccessTokenError.UnsupportedSenderConstraint                            => "NotBoundToDpopKey"
        case AccessTokenError.KeyBindingMismatch                                     => "BoundToOtherKey"
        case AccessTokenError.BearerSchemeNotAllowed                                 => "SentAsBearer"
        case other                                                                   => other.productPrefix
      }
      ("InvalidToken", problem)
    case ApiError.AuthFailed(AuthError.InvalidDpopProof(error)) =>
      val problem = error match {
        case DpopProofError.MultipleProofs                  => "Several"
        case DpopProofError.InvalidOrMissingJwk             => "NoPublicKey"
        case DpopProofError.InvalidOrMissingAccessTokenHash => "OtherToken"
        case DpopProofError.Expired                         => "TooOld"
        case DpopProofError.NotYetValid                     => "InTheFuture"
        case DpopProofError.Replayed                        => "AlreadyUsed"
        case DpopProofError.WrongMethod                     => "OtherMethod"
        case DpopProofError.WrongUri                        => "OtherUri"
        case other                                          => other.productPrefix
      }
      ("InvalidDpopProof", problem)
    case ApiError.AuthFailed(AuthError.DependencyUnavailable(dependency)) =>
      ("Unavailable", dependency.label)
    case ApiError.AuthFailed(AuthError.MissingOrUnsupportedCredentials) => ("NoCredentials", "")
    case ApiError.AuthFailed(other)                                     => (other.productPrefix, "")
    case ApiError.Overloaded(reason)                                    => ("Busy", reason.label)
    case ApiError.TimedOut                                              => ("TookTooLong", "")
    case ApiError.RouteNotFound                                         => ("NotFound", "")
    case ApiError.NotFound(_)                                           => ("Missing", "")
    case ApiError.BadRequest(_)                                         => ("Invalid", "")
    case other                                                          => (other.productPrefix, "")
  }

}
