package resourceserver.http.error

import zio.metrics.Metric
import zio.UIO

import resourceserver.model.error.AuthError

/**
  * Counts the requests that were not answered, by the reason. A client is only told a part of it.
  *
  * The labels are the names of the cases of our enums, and never something that a client sent: that
  * could be a secret, and each new value would take memory for good.
  */
object RefusalCounter {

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
    case ApiError.Refused(refusedAuthError) =>
      val problem = refusedAuthError match {
        // Only the name of the case. InvalidClaims has a text as well
        case AuthError.InvalidToken(tokenError)     => tokenError.productPrefix
        case AuthError.InvalidDpopProof(proofError) => proofError.productPrefix
        case AuthError.Unavailable(dependency)      => dependency
        case AuthError.NoCredentials | AuthError.InvalidRequest | AuthError.UseDpopNonce(_) |
            AuthError.InsufficientScope(_) | AuthError.InsufficientUserAuthentication(_) =>
          ""
      }
      (refusedAuthError.productPrefix, problem)
    case ApiError.Busy(reason) => ("Busy", reason.label)
    case other                 => (other.productPrefix, "")
  }

}
