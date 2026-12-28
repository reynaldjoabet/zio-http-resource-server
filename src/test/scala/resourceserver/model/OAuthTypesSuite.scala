package resourceserver.model

import resourceserver.model.error.ErrorCode
import resourceserver.model.introspection.{ClientAssertion, ClientAssertionType}
import resourceserver.model.jose.*
import resourceserver.model.metadata.ResourceIdentifier
import resourceserver.model.token.AccessToken
import resourceserver.testkit.TypeSuite

class OAuthTypesSuite extends TypeSuite {

  rule(
    "printable ASCII",
    ClientId.either,
    AccessToken.either
  )("a", "https://client.example", "two words", "~")("", "caf\u00e9", "a\nb", "a\u0000", "\u007f")

  rule("ScopeToken", ScopeToken.either)("tickets:read", "!")("", "a b", "a\"b", "a\\b", "\u00e9")
  rule("AuthScheme", AuthScheme.either)("Bearer", "x-custom")("", "a b", "a,b", "a=b", "a\n")
  rule("ErrorCode", ErrorCode.either)("invalid_grant", "a b")("", "a\"b", "a\\b", "a\nb")

  rule("ResourceIdentifier", ResourceIdentifier.either)(
    "https://api.example/v1?a=b",
    "urn:example:api",
    "http://[::1]:8080/",
    "https://api.example/%20"
  )(
    "",
    "/v1",
    "https://api.example/#f",
    "https://api.example/#",
    "a b",
    "a:",
    "1a:b",
    "https:",
    "https:/v1",
    "https:///v1",
    "HTTP://?a",
    "https://api.example/%zz",
    "https://api.example/\u00e9",
    "https://api.example/\n"
  )

  test("a long URI does not overflow the stack") {
    assert(ClientAssertionType.either("https://api.example/" + "a%20" * 1_000_000).isRight)
  }

  rule("any text", JwtId.either)(
    "a",
    "https://x.example",
    "\u00e9 b"
  )("")

  test("literals are checked while compiling") {
    assertEquals(ErrorCode.InvalidToken: String, "invalid_token")
    assertEquals(ResourceIdentifier("https://api.example"): String, "https://api.example")
    assert(compileErrors("ScopeToken(\"two words\")").contains("without spaces"))
    assert(compileErrors("ResourceIdentifier(\"/v1\")").contains("absolute URI"))
  }

  test("types with the same rule cannot be mixed up") {
    assert(compileErrors("val s: ScopeToken = ClientId(\"a\")").nonEmpty)
    assert(compileErrors("val c: ClientId = \"a\"").nonEmpty)
  }

  test("credentials do not print their value") {
    hidesItsValue(
      AccessToken.either("s3cr3t")
    )
    assertEquals(AccessToken.either("s3cr3t").map(_.toString), Right("AccessToken([redacted])"))
    assert(!AccessToken.either("s3cr3t\n").toString.contains("s3cr3t"))
  }

  test("credentials are equal by kind and value") {
    assert(AccessToken.either("a") == AccessToken.either("a"))
    assertEquals(AccessToken.either("a").hashCode, AccessToken.either("a").hashCode)
    assert(AccessToken.either("a") != AccessToken.either("b"))
    assert(!AccessToken.either("a.b.c").equals(ClientAssertion.either("a.b.c")))
  }

}
