package resourceserver.http.error

import zio.test.*

import resourceserver.model.{Scope, ScopeToken}
import resourceserver.model.error.{AccessTokenError, AuthError, DpopProofError}

object RefusalCounterSpec extends ZIOSpecDefault {

  private def labels(authError: AuthError) =
    RefusalCounter.labels(ApiError.Refused(authError)).toTuple

  def spec = suite("RefusalCounter")(
    test("names the error and the problem") {
      assertTrue(
        labels(AuthError.InvalidToken(AccessTokenError.Expired)) == ("InvalidToken", "Expired"),
        labels(AuthError.InvalidDpopProof(DpopProofError.AlreadyUsed)) ==
          ("InvalidDpopProof", "AlreadyUsed"),
        labels(AuthError.Unavailable("used proofs")) == ("Unavailable", "used proofs"),
        labels(AuthError.NoCredentials) == ("NoCredentials", ""),
        RefusalCounter.labels(ApiError.Busy(ApiError.BusyReason.Concurrency)).toTuple ==
          ("Busy", "concurrency"),
        RefusalCounter.labels(ApiError.Busy(ApiError.BusyReason.ClientConcurrency)).toTuple ==
          ("Busy", "client_concurrency"),
        RefusalCounter.labels(ApiError.Busy(ApiError.BusyReason.UnsentBytes)).toTuple ==
          ("Busy", "unsent_bytes")
      )
    },
    test("leaves out texts that could have a part of what a client sent") {
      assertTrue(
        labels(AuthError.InvalidToken(AccessTokenError.InvalidClaims("sent \"text\""))) ==
          ("InvalidToken", "InvalidClaims"),
        labels(AuthError.InvalidDpopProof(DpopProofError.InvalidClaims("sent \"text\""))) ==
          ("InvalidDpopProof", "InvalidClaims"),
        labels(AuthError.InsufficientScope(Scope(ScopeToken("accounts:read")))) ==
          ("InsufficientScope", "")
      )
    }
  )

}
