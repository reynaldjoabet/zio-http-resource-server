package resourceserver.model

import resourceserver.model.error.AuthError
import resourceserver.model.token.AccessTokenClaims

/**
  * A request that may not use the API.
  *
  * @param claims
  *   the claims of its token, when the authorization server made it and it is valid now. The sender
  *   need not be its owner: it may have been stolen. None for every other token, because anybody
  *   can write any name in one
  */
final case class RefusedRequest(error: AuthError, claims: Option[AccessTokenClaims])
    derives CanEqual
