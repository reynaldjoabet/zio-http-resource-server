package resourceserver.model.introspection

/**
  * What a form says about who the client is (RFC 7521 section 4.2): a signed JWT with
  * [[ClientAssertionClaims]]. Here the client is this API, when it asks the authorization server
  * about a token.
  *
  * This is `private_key_jwt`, one of the two methods that the FAPI 2.0 Security Profile (section
  * 5.3.2) lets an authorization server accept from clients. Holding the API to it as well is our
  * own rule.
  */
final case class ClientAuthentication(
    clientAssertion: ClientAssertion,
    clientAssertionType: ClientAssertionType = ClientAssertionType.JwtBearer
) derives CanEqual {

  def parameters: FormParameters =
    FormParameters(
      "client_assertion_type" -> clientAssertionType,
      "client_assertion"      -> clientAssertion.value
    )

}
