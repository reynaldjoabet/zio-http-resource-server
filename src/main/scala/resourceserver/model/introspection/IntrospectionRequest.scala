package resourceserver.model.introspection

import resourceserver.model.token.*

// RFC 7662, OAuth 2.0 Token Introspection.

/**
  * Asks the server about a token (section 2.1). The answer is an [[IntrospectionResponse]]. The API
  * that asks has to prove who it is, with
  * [[resourceserver.model.introspection.ClientAuthentication]].
  */
final case class IntrospectionRequest(token: AccessToken, tokenTypeHint: TokenTypeHint)
    derives CanEqual {

  def parameters: FormParameters =
    FormParameters("token" -> token.value, "token_type_hint" -> tokenTypeHint)

}
