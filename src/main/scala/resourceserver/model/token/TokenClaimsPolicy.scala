package resourceserver.model.token

/**
  * Controls whether claims that restrict or delegate authority are accepted. Both are refused by
  * default so no route accidentally ignores them; opt in only when routes enforce them via
  * [[AccessTokenClaims.decodeCustomClaims]] or [[AccessTokenClaims.decodeIntrospectionClaims]].
  */
final case class TokenClaimsPolicy(
    allowAuthorizationDetails: Boolean = false,
    allowAct: Boolean = false
) derives CanEqual

object TokenClaimsPolicy {

  /**
    * Refuses both `authorization_details` and `act`.
    */
  val Strict: TokenClaimsPolicy = TokenClaimsPolicy()

}
