package resourceserver.model.token

import java.time.Instant

import resourceserver.model.{ClientId, Issuer, JsonCodecs, Scope}
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import resourceserver.model.jose.*
import resourceserver.model.JsonCodecs.given

/**
  * The claims of an access token that is a JWT (RFC 9068 section 2.2). Its `typ` header is
  * [[resourceserver.model.jose.JwtType.AccessToken]].
  *
  * Other claims are skipped, also `authorization_details`, which can allow less than the scope
  * does. Add a claim here when a route needs it.
  *
  * @param aud
  *   the APIs that the token is for. Each checks that it is one of them
  * @param sub
  *   the user, or the client if no user is involved
  * @param jti
  *   names this token
  * @param nbf
  *   when the token starts to be valid
  * @param cnf
  *   the key the token is bound to. The API checks that the sender has it
  */
final case class AccessTokenClaims(
    iss: Issuer,
    exp: Instant,
    aud: Audience,
    sub: Subject,
    clientId: ClientId,
    iat: Instant,
    jti: JwtId,
    // Not in RFC 9068, but a token that has it must not be accepted earlier (RFC 7519 section 4.1.5)
    nbf: Option[Instant] = None,
    scope: Option[Scope] = None,
    cnf: Option[Confirmation] = None
) derives CanEqual

object AccessTokenClaims {
  given JsonValueCodec[AccessTokenClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
