package resourceserver.model

import resourceserver.model.dpop.DpopNonce
import resourceserver.model.token.AccessTokenClaims

/**
  * A request that may use the API.
  *
  * @param claims
  *   of its token, for deciding what the caller may do
  * @param nextNonce
  *   goes in the `DPoP-Nonce` header of the answer, when the client needs a new one
  */
final case class VerifiedRequest(claims: AccessTokenClaims, nextNonce: Option[DpopNonce])
