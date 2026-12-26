package resourceserver.model.introspection

import java.time.Instant

import resourceserver.model.*
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import resourceserver.model.jose.*
import resourceserver.model.JsonCodecs.given

/**
  * The claims of the JWT with which this API authenticates as a client (RFC 7523 section 3). `iss`
  * and `sub` are both its client id.
  *
  * @param aud
  *   only the issuer identifier of the authorization server (RFC 10070 section 4), so that the JWT
  *   cannot be used at another one
  */
final case class AssertionClaims(
    iss: TokenIssuer,
    sub: Subject,
    aud: Audience,
    exp: Instant,
    iat: Instant,
    jti: JwtId
) derives CanEqual

object AssertionClaims {
  given JsonValueCodec[AssertionClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
