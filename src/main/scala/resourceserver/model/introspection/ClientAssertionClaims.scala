package resourceserver.model.introspection

import zio.json.JsonCodec

import resourceserver.model.*
import io.github.iltotore.iron.zioJson.given
import resourceserver.model.jose.*

/**
  * The claims of the JWT with which this API authenticates as a client (RFC 7523 section 3). `iss`
  * and `sub` are both its client id.
  *
  * @param aud
  *   only the issuer identifier of the authorization server (RFC 10070 section 4), so that the JWT
  *   cannot be used at another one
  */
final case class ClientAssertionClaims(
    iss: JwtIssuer,
    sub: Subject,
    aud: Audience,
    exp: NumericDate,
    iat: NumericDate,
    jti: JwtId
) derives CanEqual,
      JsonCodec
