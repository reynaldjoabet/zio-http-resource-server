package resourceserver.model

import java.time.Instant

import scala.concurrent.{Await, Promise}
import scala.concurrent.duration.*
import scala.util.{Failure, Success}

import resourceserver.model.dpop.*
import resourceserver.model.error.ErrorResponse
import resourceserver.model.introspection.*
import resourceserver.model.jose.*
import resourceserver.model.metadata.ProtectedResourceMetadata
import resourceserver.model.token.AccessTokenClaims
import resourceserver.testkit.TypeSuite

class OAuthDocumentsSuite extends TypeSuite {

  test("ErrorResponse") {
    keepsEverything[ErrorResponse](
      """{"error":"invalid_client","error_description":"Unknown client."}"""
    )
    refuses[ErrorResponse]("""{"error_description":"x"}""", "error")
  }

  test("IntrospectionResponse: only whether the token is active, whatever else is there") {
    def active(json: String) = JsonDocument.read[IntrospectionResponse](json).map(_.active)
    assertEquals(active("""{"active":true,"scope":"a b","cnf":{"jkt":"x"},"exp":1}"""), Right(true))
    assertEquals(active("""{"active":false}"""), Right(false))
    List("{}", """{"active":"true"}""", """{"active":null}""", """{"active":1}""", "[]")
      .foreach(json => assert(active(json).isLeft, json))
  }

  test("an audience is one text or a list, and not empty") {
    def aud(json: String) = JsonDocument.read[Audience](json)
    assertEquals(aud("\"a\""), Right(Audience(AudienceMember("a"))))
    assertEquals(aud("[\"a\"]"), aud("\"a\""))
    assertEquals(aud(" [\"b\",\"a\"]").map(JsonDocument.write), Right("""["a","b"]"""))
    assertEquals(aud("[\"a\"]").map(JsonDocument.write), Right("\"a\""))
    List("[]", "\"\"", "[\"a\",\"\"]", "1", "null", "{}").foreach(json =>
      assert(aud(json).isLeft, json)
    )
  }

  test("times are seconds since 1970, with or without a fraction") {
    import JsonCodecs.given
    def time(json: String) = JsonDocument.read[Instant](json)
    assertEquals(time("1700000000"), Right(Instant.ofEpochSecond(1700000000)))
    assertEquals(time("1.5"), Right(Instant.ofEpochMilli(1500)))
    assertEquals(time("-1.5"), Right(Instant.ofEpochMilli(-1500)))
    assertEquals(JsonDocument.write(Instant.ofEpochMilli(1500)), "1")
    List("1e300", "\"1\"", "null", "-1e18").foreach(json => assert(time(json).isLeft, json))
  }

  test("claims of access tokens, assertions and DPoP proofs") {
    keepsEverything[AccessTokenClaims](
      """{"iss":"https://as.example","exp":2,"aud":"https://api.example","sub":"s","client_id":"c","iat":1,"jti":"j",
        |"nbf":1,"scope":"a","cnf":{"jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}}""".stripMargin
    )
    refuses[AccessTokenClaims]("""{"iss":"http://as.example"}""", "Should be an https URL")
    keepsEverything[AssertionClaims](
      """{"iss":"c","sub":"c","aud":"https://as.example","exp":2,"iat":1,"jti":"j"}"""
    )
    keepsEverything[DpopProofClaims](
      """{"jti":"-BwC3ESc6acc2lTc","htm":"POST","htu":"https://server.example.com/token","iat":1562262616,
        |"ath":"fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo","nonce":"n"}""".stripMargin
    )
    refuses[DpopProofClaims](
      """{"jti":"j","htm":"GET","htu":"https://x.example/?a=b","iat":1}""",
      "no query"
    )
  }

  test("ProtectedResourceMetadata: written and checked") {
    val document =
      """{"resource":"https://api.example/v1","authorization_servers":["https://as.example"],
        |"scopes_supported":["a:b"],"bearer_methods_supported":["header"],
        |"dpop_signing_alg_values_supported":["ES256"],"dpop_bound_access_tokens_required":true}""".stripMargin
    keepsEverything[ProtectedResourceMetadata](document)
    refuses[ProtectedResourceMetadata](
      document.replace("https://as.example", "http://as.example"),
      "https URL"
    )
    refuses[ProtectedResourceMetadata](document.replace("a:b", "a b"), "without spaces")
  }

  test("a refused document is not quoted") {
    val bad = JsonDocument.read[ErrorResponse]("""{"error":"s3cr3t\n"}""")
    assert(bad.isLeft && !bad.toString.contains("s3cr3t"), bad)
  }

  test("deeply nested JSON does not overflow a small stack") {
    val depth = 1000000
    val lists = "[" * depth + "]" * depth
    val valid =
      """"iss":"https://as.example","exp":2,"aud":"a","sub":"s","client_id":"c","iat":1,"jti":"j""" + "\""
    onSmallStack {
      // Members that no class knows, such as `act`, are skipped, whatever their depth.
      assert(JsonDocument.read[AccessTokenClaims](s"""{$valid,"act":$lists}""").isRight)
    }
  }

  /**
    * The default size of a stack depends on the system: 2 MB on a Mac with an ARM chip, 1 MB on
    * Linux x64.
    */
  private def onSmallStack(test: => Unit): Unit = {
    val outcome = Promise[Unit]()
    // Try does not catch a StackOverflowError
    def run(): Unit =
      outcome.complete {
        try Success(test)
        catch { case error: Throwable => Failure(error) }
      }: Unit
    Thread(null, () => run(), "small-stack", 256 * 1024).start()
    Await.result(outcome.future, 30.seconds)
  }

}
