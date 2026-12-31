package resourceserver.model

import java.time.Instant

import scala.concurrent.{Await, Promise}
import scala.concurrent.duration.*
import scala.util.{Failure, Success}

import zio.json.*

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
    def active(json: String) = JsonReader.read[IntrospectionResponse](json).map(_.active)
    assertEquals(active("""{"active":true,"scope":"a b","cnf":{"jkt":"x"},"exp":1}"""), Right(true))
    assertEquals(active("""{"active":false}"""), Right(false))
    List("{}", """{"active":"true"}""", """{"active":null}""", """{"active":1}""", "[]")
      .foreach(json => assert(active(json).isLeft, json))
  }

  test("what a token or an answer allows less, or who acts for the user, is noticed") {
    def unsupportedMembersOf(members: String) = JsonReader
      .read[IntrospectionResponse](s"""{"active":true$members}""")
      .map(answer => (answer.authorizationDetails.isDefined, answer.act.isDefined))
    assertEquals(unsupportedMembersOf(""), Right((false, false)))
    assertEquals(
      unsupportedMembersOf(""","act":null,"authorization_details":null"""),
      Right((false, false))
    )
    assertEquals(
      unsupportedMembersOf(""","authorization_details":[{"type":"a"}]"""),
      Right((true, false))
    )
    List("{}", "[]", "\"\"", "false", "0").foreach(value =>
      assertEquals(unsupportedMembersOf(s""","act":$value"""), Right((false, true)), value)
    )
    assert(unsupportedMembersOf(""","act":{"sub":""").isLeft)
  }

  test("an audience is one text or a list, and not empty") {
    def aud(json: String) = JsonReader.read[Audience](json)
    assertEquals(aud("\"a\""), Right(Audience(AudienceMember("a"))))
    assertEquals(aud("[\"a\"]"), aud("\"a\""))
    assertEquals(aud(" [\"b\",\"a\"]").map(_.toJson), Right("""["a","b"]"""))
    assertEquals(aud("[\"a\"]").map(_.toJson), Right("\"a\""))
    List("[]", "\"\"", "[\"a\",\"\"]", "1", "null", "{}").foreach(json =>
      assert(aud(json).isLeft, json)
    )
  }

  test("times are seconds since 1970, with or without a fraction") {
    def time(json: String): Either[String, Instant] =
      JsonReader.read[List[NumericDate]](s"[$json]").map(_.head)
    assertEquals(time("1700000000"), Right(Instant.ofEpochSecond(1700000000)))
    assertEquals(time("1.5"), Right(Instant.ofEpochMilli(1500)))
    assertEquals(time("-1.5"), Right(Instant.ofEpochMilli(-1500)))
    assertEquals(NumericDate(Instant.ofEpochMilli(1500)).toJson, "1")
    List(
      "1e300",
      "\"1\"",
      "null",
      "-1e18",
      "NaN",
      "Infinity",
      "-Infinity",
      "\"2020-01-01T00:00:00Z\""
    ).foreach(json => assert(time(json).isLeft, json))
  }

  test("claims of access tokens, assertions and DPoP proofs") {
    keepsEverything[AccessTokenClaims](
      """{"iss":"https://as.example","exp":2,"aud":"https://api.example","sub":"s","client_id":"c","iat":1,"jti":"j",
        |"nbf":1,"scope":"a","auth_time":1,"acr":"1","cnf":{"jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}}""".stripMargin
    )
    assertEquals(
      JsonReader
        .read[AccessTokenClaims](
          """{"iss":"https://as.example","exp":2,"aud":"https://api.example","sub":"s","client_id":"c","iat":1,"jti":"j","scope":""}"""
        )
        .map(_.scope),
      Right(None)
    )
    refuses[AccessTokenClaims](
      """{"iss":"https://as.example","exp":2,"aud":"https://api.example","sub":"s","client_id":"c","iat":1,"jti":"j","scope":"a  b"}""",
      ".scope("
    )
    refuses[AccessTokenClaims]("""{"iss":"http://as.example"}""", "Should be an https URL")
    keepsEverything[ClientAssertionClaims](
      """{"iss":"c","sub":"c","aud":"https://as.example","exp":2,"iat":1,"jti":"j"}"""
    )
    keepsEverything[DpopProofClaims](
      """{"jti":"-BwC3ESc6acc2lTc","htm":"POST","htu":"https://server.example.com/token","iat":1562262616,
        |"ath":"fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo","nonce":"n"}""".stripMargin
    )
    keepsEverything[DpopProofClaims](
      """{"jti":"j","htm":"GET","htu":"https://x.example/?a=b#c","iat":1}"""
    )
    refuses[DpopProofClaims](
      """{"jti":"j","htm":"GET","htu":"/relative","iat":1}""",
      "http or https URL"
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
    val bad = JsonReader.read[ErrorResponse]("""{"error":"s3cr3t\n"}""")
    assert(bad.isLeft && !bad.toString.contains("s3cr3t"), bad)
  }

  test("nothing may come after the document, and nothing may be there twice") {
    def active(json: String) = JsonReader.read[IntrospectionResponse](json).map(_.active)
    assertEquals(active(" {\"active\":true} \r\n\t"), Right(true))
    List(
      """{"active":true}x""",
      """{"active":true}{"active":false}""",
      """{"active":true}]""",
      """{"active":true,"active":false}""",
      """{"active":true""",
      ""
    ).foreach(json => assert(active(json).isLeft, json))
  }

  test("bytes that are not UTF-8 are refused, and not replaced") {
    def subject(bytes: Array[Byte]) =
      JsonReader.read[Audience]("\"a".getBytes("UTF-8") ++ bytes ++ "\"".getBytes("UTF-8"))
    assertEquals(subject("\u00e9".getBytes("UTF-8")), Right(Audience(AudienceMember("a\u00e9"))))
    assertEquals(subject(Array(0xff.toByte)), Left("Should be UTF-8"))
    assertEquals(subject(Array(0xc3.toByte)), Left("Should be UTF-8"))
  }

  test("deeply nested JSON does not overflow a small stack") {
    val depth = 1000000
    val lists = "[" * depth + "]" * depth
    val valid =
      """"iss":"https://as.example","exp":2,"aud":"a","sub":"s","client_id":"c","iat":1,"jti":"j""" + "\""
    onSmallStack {
      // Members that no class knows are skipped, whatever their depth, and so is what is in `act`
      List("other", "act", "authorization_details").foreach(name =>
        assert(JsonReader.read[AccessTokenClaims](s"""{$valid,"$name":$lists}""").isRight)
      )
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
