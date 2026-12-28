package resourceserver.model.introspection

import resourceserver.model.token.AccessToken
import munit.FunSuite

/**
  * The form that this API sends to the introspection endpoint.
  */
class FormsSuite extends FunSuite {

  private def valueOf[A](result: Either[String, A]): A =
    result.fold(message => fail(message), identity)

  test("encoding as in RFC 6749 appendix B") {
    assertEquals(
      FormParameters("a" -> " %&+\u00a3\u20ac").render,
      "a=+%25%26%2B%C2%A3%E2%82%AC"
    )
    assertEquals(FormParameters().render, "")
  }

  test("prints the names and not the values") {
    assertEquals(
      FormParameters("password" -> "hunter2", "x" -> "1").toString,
      "FormParameters(password, x)"
    )
  }

  test("IntrospectionRequest: the example of RFC 7662 section 2.1, with private_key_jwt") {
    val introspectionRequest =
      IntrospectionRequest(
        valueOf(AccessToken.either("mF_9.B5f-4.1JqM")),
        TokenTypeHint.AccessToken
      )
    val clientAuthentication = ClientAuthentication(valueOf(ClientAssertion.either("a.b.c")))
    assertEquals(
      (introspectionRequest.parameters ++ clientAuthentication.parameters).render,
      "token=mF_9.B5f-4.1JqM&token_type_hint=access_token" +
        "&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer" +
        "&client_assertion=a.b.c"
    )
  }

}
