package resourceserver.http.error

import zio.test.*

import resourceserver.model.{Scope, ScopeToken}
import resourceserver.model.dpop.DpopNonce
import resourceserver.model.error.{AccessTokenError, AuthError, DpopProofError}

object ApiErrorSpec extends ZIOSpecDefault {

  def spec = suite("ApiError")(
    test("the answers have the status and the header that the RFCs ask for") {
      def answer(error: AuthError) =
        (ApiError.Refused(error).status.code, ApiError.challenge(error).map(_.render))
      val algs = "algs=\"ES256 PS256 Ed25519 EdDSA\""
      assertTrue(
        answer(AuthError.NoCredentials) == (401, Some(s"DPoP $algs")),
        answer(AuthError.InvalidRequest) == (
          400,
          Some(s"DPoP error=\"invalid_request\", $algs")
        ),
        answer(AuthError.InvalidToken(AccessTokenError.Expired)) ==
          (401, Some(s"DPoP error=\"invalid_token\", $algs")),
        answer(AuthError.InvalidProof(DpopProofError.TooOld)) ==
          (401, Some(s"DPoP error=\"invalid_dpop_proof\", $algs")),
        answer(AuthError.NonceNeeded(DpopNonce("a"))) ==
          (401, Some(s"DPoP error=\"use_dpop_nonce\", $algs")),
        answer(AuthError.InsufficientScope(Scope(ScopeToken("accounts:read")))) ==
          (403, Some(s"DPoP scope=\"accounts:read\", error=\"insufficient_scope\", $algs")),
        answer(AuthError.Unavailable("keys")) == (503, None)
      )
    }
  )

}
