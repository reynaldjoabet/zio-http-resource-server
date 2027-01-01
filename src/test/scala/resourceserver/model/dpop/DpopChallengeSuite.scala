package resourceserver.model.dpop

import java.util.concurrent.TimeUnit.MINUTES

import munit.FunSuite
import resourceserver.model.{HttpsUrl, NonNegativeDuration, OAuthScope, ScopeToken}
import resourceserver.model.error.ErrorCode
import resourceserver.model.token.{Acr, AuthenticationRequirements}

class DpopChallengeSuite extends FunSuite {

  private val signingAlgorithms = "algs=\"ES256 PS256 Ed25519 EdDSA\""

  test("without credentials there is no error, only the algorithms") {
    assertEquals(DpopChallenge().render, s"DPoP $signingAlgorithms")
  }

  test("every parameter") {
    val challenge = DpopChallenge(
      Some(OAuthScope(ScopeToken("b"), ScopeToken("a"))),
      Some(ErrorCode.InsufficientScope),
      Some(HttpsUrl("https://api.example/.well-known/oauth-protected-resource")),
      Some(
        AuthenticationRequirements(
          NonNegativeDuration(1, MINUTES),
          List(Acr("passkey"), Acr("a:otp"))
        )
      )
    )
    assertEquals(
      challenge.render,
      "DPoP scope=\"a b\", error=\"insufficient_scope\", acr_values=\"passkey a:otp\", max_age=\"60\", " +
        s"resource_metadata=\"https://api.example/.well-known/oauth-protected-resource\", $signingAlgorithms"
    )
  }

  test("no value can end the quotes or add a header") {
    List("a\"b", "a\\b", "a\r\nb").foreach { text =>
      assert(ScopeToken.either(text).isLeft)
      assert(ErrorCode.either(text).isLeft)
      assert(Acr.either(text).isLeft)
      assert(HttpsUrl.either(s"https://x.example/$text").isLeft)
    }
  }

}
