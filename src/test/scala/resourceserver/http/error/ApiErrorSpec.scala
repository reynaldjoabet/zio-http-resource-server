package resourceserver.http.error

import java.util.concurrent.TimeUnit.MINUTES

import zio.test.*

import resourceserver.model.{PositiveDuration, Scope, ScopeToken}
import resourceserver.model.dpop.DpopNonce
import resourceserver.model.error.{AccessTokenError, AuthError, DpopProofError}
import resourceserver.model.token.AuthenticationRequirements

object ApiErrorSpec extends ZIOSpecDefault {

  def spec = suite("ApiError")(
    test("the answers have the status and the header that the RFCs ask for") {
      def answer(authError: AuthError) =
        (ApiError.Refused(authError).status.code, ApiError.challenge(authError).map(_.render))
      val algs = "algs=\"ES256 PS256 Ed25519 EdDSA\""
      assertTrue(
        answer(AuthError.NoCredentials) == (401, Some(s"DPoP $algs")),
        answer(AuthError.InvalidRequest) == (
          400,
          Some(s"DPoP error=\"invalid_request\", $algs")
        ),
        answer(AuthError.InvalidToken(AccessTokenError.Expired)) ==
          (401, Some(s"DPoP error=\"invalid_token\", $algs")),
        answer(AuthError.InvalidDpopProof(DpopProofError.TooOld)) ==
          (401, Some(s"DPoP error=\"invalid_dpop_proof\", $algs")),
        answer(AuthError.UseDpopNonce(DpopNonce("a"))) ==
          (401, Some(s"DPoP error=\"use_dpop_nonce\", $algs")),
        answer(AuthError.InsufficientScope(Scope(ScopeToken("accounts:read")))) ==
          (403, Some(s"DPoP scope=\"accounts:read\", error=\"insufficient_scope\", $algs")),
        answer(
          AuthError.InsufficientUserAuthentication(
            AuthenticationRequirements(PositiveDuration(5, MINUTES))
          )
        ) ==
          (
            401,
            Some(s"DPoP error=\"insufficient_user_authentication\", max_age=\"300\", $algs")
          ),
        answer(AuthError.Unavailable("keys")) == (503, None)
      )
    }
  )

}
