package resourceserver.http.error

import zio.test.*

import resourceserver.model.{OAuthScope, ScopeToken}
import resourceserver.model.error.{AccessTokenError, AuthError, DpopProofError}
import resourceserver.model.error.AuthDependency

object ApiErrorMetricsSpec extends ZIOSpecDefault {

  private def labels(authError: AuthError) =
    ApiErrorMetrics.labels(ApiError.AuthFailed(authError)).toTuple

  def spec = suite("ApiErrorMetrics")(
    test("preserves historical labels for renamed cases and both kinds of 404") {
      assertTrue(
        labels(AuthError.InvalidToken(AccessTokenError.Inactive)) == ("InvalidToken", "Revoked"),
        labels(AuthError.InvalidToken(AccessTokenError.IntrospectionClaimMismatch)) == (
          "InvalidToken",
          "Revoked"
        ),
        labels(AuthError.InvalidToken(AccessTokenError.KeyBindingMismatch)) == (
          "InvalidToken",
          "BoundToOtherKey"
        ),
        labels(AuthError.InvalidDpopProof(DpopProofError.WrongMethod)) == (
          "InvalidDpopProof",
          "OtherMethod"
        ),
        labels(AuthError.InvalidDpopProof(DpopProofError.WrongUri)) == (
          "InvalidDpopProof",
          "OtherUri"
        ),
        labels(AuthError.DependencyUnavailable(AuthDependency.SigningKeys)) == (
          "Unavailable",
          "signing keys"
        ),
        labels(AuthError.DependencyUnavailable(AuthDependency.Introspection)) == (
          "Unavailable",
          "introspection"
        ),
        ApiErrorMetrics.labels(ApiError.RouteNotFound).toTuple == ("NotFound", ""),
        ApiErrorMetrics.labels(ApiError.NotFound("example")).toTuple == ("Missing", ""),
        ApiErrorMetrics.labels(ApiError.BadRequest("example")).toTuple == ("Invalid", ""),
        ApiErrorMetrics.labels(ApiError.TimedOut).toTuple == ("TookTooLong", "")
      )
    },
    test("names the error and the problem") {
      assertTrue(
        labels(AuthError.InvalidToken(AccessTokenError.Expired)) == ("InvalidToken", "Expired"),
        labels(AuthError.InvalidDpopProof(DpopProofError.Replayed)) ==
          ("InvalidDpopProof", "AlreadyUsed"),
        labels(AuthError.DependencyUnavailable(AuthDependency.ProofStore)) == (
          "Unavailable",
          "used proofs"
        ),
        labels(AuthError.MissingOrUnsupportedCredentials) == ("NoCredentials", ""),
        ApiErrorMetrics.labels(ApiError.Overloaded(ApiError.OverloadReason.Concurrency)).toTuple ==
          ("Busy", "concurrency"),
        ApiErrorMetrics
          .labels(ApiError.Overloaded(ApiError.OverloadReason.ClientConcurrency))
          .toTuple ==
          ("Busy", "client_concurrency"),
        ApiErrorMetrics.labels(ApiError.Overloaded(ApiError.OverloadReason.UnsentBytes)).toTuple ==
          ("Busy", "unsent_bytes")
      )
    },
    test("leaves out texts that could have a part of what a client sent") {
      assertTrue(
        labels(AuthError.InvalidToken(AccessTokenError.InvalidClaims("sent \"text\""))) ==
          ("InvalidToken", "InvalidClaims"),
        labels(AuthError.InvalidDpopProof(DpopProofError.InvalidClaims("sent \"text\""))) ==
          ("InvalidDpopProof", "InvalidClaims"),
        labels(AuthError.InsufficientScope(OAuthScope(ScopeToken("accounts:read")))) ==
          ("InsufficientScope", "")
      )
    }
  )

}
