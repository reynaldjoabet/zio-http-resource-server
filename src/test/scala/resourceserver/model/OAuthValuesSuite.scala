package resourceserver.model

import resourceserver.model.dpop.*
import resourceserver.model.introspection.{ClientAssertion, ClientAssertionType, JwtIssuer}
import resourceserver.model.jose.*
import resourceserver.model.metadata.ResourceIdentifier
import resourceserver.model.token.{AccessToken, CertificateThumbprint}
import resourceserver.testkit.{RegisteredValues, TypeSuite}
import resourceserver.testkit.TestCredentials.accessToken

/**
  * The values of the extensions of OAuth 2.0.
  */
class OAuthValuesSuite extends TypeSuite {

  rule("Issuer", Issuer.either)(
    "https://as.example",
    "https://as.example:8443/tenant",
    "https://[::1]/"
  )(
    "",
    "http://as.example",
    "https://",
    "https:///x",
    "https://as.example?a=b",
    "https://as.example#f",
    "as.example",
    "https://as.example/a b"
  )
  rule("HttpsUrl", HttpsUrl.either)("https://as.example/jwks?v=1")(
    "http://as.example/jwks",
    "https://as.example/#f",
    "https:///jwks",
    "https://?a"
  )
  rule("HttpTargetUri", HttpTargetUri.either)(
    "https://api.example/v1",
    "http://localhost:8080/",
    "https://api.example/v1?a=b",
    "https://api.example/v1#f",
    "https://api.example/v1?a=b#f"
  )(
    "/v1",
    "https://?a=b",
    "https://#f",
    "https://api.example/v1?a b"
  )

  rule("StringOrURI", JwtIssuer.either, Subject.either, AudienceMember.either)(
    "client-1",
    "https://as.example/a?b#c",
    "urn:example:a",
    "caf\u00e9"
  )("", "a b:c", ":a", "1a:b", "https://x.example/ ")

  rule("OAuthScope", OAuthScope.either)("a", "a b", "tickets:read tickets:write")(
    "",
    " ",
    "a ",
    " a",
    "a  b",
    "a\tb",
    "a \"b\""
  )
  rule("hashes", JwkThumbprint.either, CertificateThumbprint.either, AccessTokenHash.either)(
    "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" // RFC 9449 section 6.1
  )("", "a" * 42, "a" * 44, "a" * 42 + "=")
  rule("DpopProof", DpopProof.either)("a.b.c")("", "a.b", "a.b.", "a.b.c.d.e")
  rule("JWTs", ClientAssertion.either)("a.b.c")(
    "a..c.d.e",
    "a.b.",
    "a.b.c.d",
    "a b.c.d"
  )
  rule("DpopNonce", DpopNonce.either)("eyJ7S_zG.eyJH0-Z.HX4w-7v")("", "a b", "a\"b")
  rule("HttpMethod", HttpMethod.either)("GET", "M-SEARCH")("", "GET ", "a/b")
  rule("ClientAssertionType", ClientAssertionType.either)(
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
  )(
    "",
    "jwt"
  )
  test("the hash of an access token is the one of the example in RFC 9449, figures 13 and 14") {
    assertEquals(
      AccessTokenHash.of(accessToken("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU")),
      AccessTokenHash("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
    )
  }

  test("the order of scopes does not matter") {
    assertEquals(OAuthScope.either("b a"), OAuthScope.either("a b"))
    assertEquals(OAuthScope.either("b a").map(_.render), Right("a b"))
  }

  test("JWT types are compared as media types") {
    assert(JwtType("application/at+jwt").sameAs(JwtType.AccessToken))
    assert(JwtType.AccessToken.sameAs(JwtType("application/at+jwt")))
    assert(JwtType("DPoP+JWT").sameAs(JwtType.DpopProof))
    assert(!JwtType.DpopProof.sameAs(JwtType.AccessToken))
    assert(!JwtType("JWT").sameAs(JwtType.AccessToken))
    assert(!JwtType("text/at+jwt").sameAs(JwtType.AccessToken))
    assert(JwtType.either("").isLeft)
  }

  test("credentials do not print their value") {
    hidesItsValue(
      ClientAssertion.either("s3cr3t.a.b"),
      DpopProof.either("s3cr3t.a.b")
    )
  }

  test("long URLs and tokens do not overflow the stack") {
    val longEncodedValue = "a%20" * 1_000_000
    assert(HttpsUrl.either("https://x.example/" + longEncodedValue).isRight)
    assert(Issuer.either("https://x.example/" + longEncodedValue).isRight)
    assert(Subject.either("urn:" + longEncodedValue).isRight)
    assert(ClientAssertion.either(s"a.${"b" * 4_000_000}.c").isLeft)
  }

  longest("names", 255, ClientId.either, JwtId.either)("a" * _)

  longest("URIs", 4000, ResourceIdentifier.either)(length => "urn:" + "a" * (length - 4))
  longest("DpopProof", 4000, DpopProof.either)(length => "a.b." + "c" * (length - 4))
  longest("tokens", 51200, AccessToken.either)("a" * _)
  longest("JWTs", 51200, ClientAssertion.either)(length => "a.b." + "c" * (length - 4))

  test("a scope includes another one") {
    val scope = OAuthScope(ScopeToken("a"), ScopeToken("b"))
    assert(
      scope.includes(OAuthScope(ScopeToken("a"))) && !scope.includes(OAuthScope(ScopeToken("A")))
    )
    assert(scope.includes(OAuthScope(ScopeToken("b"))) && scope.includes(scope))
    assert(!scope.includes(OAuthScope(ScopeToken("b"), ScopeToken("c"))))
  }

  test("FAPI 2.0 allows PS256, ES256 and EdDSA, also under its newer name") {
    import JwsAlgorithm.*
    val signing = RegisteredValues.SigningAlgorithms.flatMap(JwsAlgorithm.either(_).toOption)
    assertEquals(signing.filter(_.isAllowedByFapi2), Set(PS256, ES256, EdDSA, Ed25519))
    List("none", "HS256", "RS256", "ES384", "es256", "x")
      .flatMap(JwsAlgorithm.either(_).toOption)
      .foreach(algorithm => assert(!algorithm.isAllowedByFapi2, algorithm))
  }

}
