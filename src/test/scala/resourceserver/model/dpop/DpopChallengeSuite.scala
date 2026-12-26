package resourceserver.model.dpop

import munit.FunSuite
import resourceserver.model.{HttpsUrl, Scope, ScopeToken}
import resourceserver.model.error.ErrorCode

class DpopChallengeSuite extends FunSuite {

  private val algs = "algs=\"ES256 PS256 Ed25519 EdDSA\""

  test("without credentials there is no error, only the algorithms") {
    assertEquals(DpopChallenge().render, s"DPoP $algs")
  }

  test("every parameter") {
    val challenge = DpopChallenge(
      Some(Scope(ScopeToken("b"), ScopeToken("a"))),
      Some(ErrorCode.InsufficientScope),
      Some(HttpsUrl("https://api.example/.well-known/oauth-protected-resource"))
    )
    assertEquals(
      challenge.render,
      "DPoP scope=\"a b\", error=\"insufficient_scope\", " +
        s"resource_metadata=\"https://api.example/.well-known/oauth-protected-resource\", $algs"
    )
  }

  test("no value can end the quotes or add a header") {
    List("a\"b", "a\\b", "a\r\nb").foreach { text =>
      assert(ScopeToken.either(text).isLeft)
      assert(ErrorCode.either(text).isLeft)
      assert(HttpsUrl.either(s"https://x.example/$text").isLeft)
    }
  }

}
