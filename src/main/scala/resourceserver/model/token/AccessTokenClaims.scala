package resourceserver.model.token

import zio.json.{jsonMemberNames, JsonCodec, SnakeCase}

import resourceserver.model.{ClientId, Issuer, Scope, UnreadMember}
import io.github.iltotore.iron.zioJson.given
import resourceserver.model.jose.*

/**
  * The claims of an access token that is a JWT (RFC 9068 section 2.2). Its `typ` header is
  * [[resourceserver.model.jose.JwtType.AccessToken]].
  *
  * Other claims are skipped. Add a claim here when a route needs it.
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
  * @param authTime
  *   when the user logged in (section 2.2.1). A token that was refreshed keeps the time of the
  *   login. Missing when no user is involved
  * @param acr
  *   how the user logged in. Only compared with the names that a route accepts, so it is kept as it
  *   was sent
  * @param authorizationDetails
  *   what the token allows, more exactly than its scope (RFC 9396), such as only one account. No
  *   route can check that yet, so a token that has it is refused. To use it, read it here instead
  * @param act
  *   who acts for the user (RFC 8693 section 4.1). Refused as well, so that nobody is taken for the
  *   user
  */
@jsonMemberNames(SnakeCase)
final case class AccessTokenClaims(
    iss: Issuer,
    exp: NumericDate,
    aud: Audience,
    sub: Subject,
    clientId: ClientId,
    iat: NumericDate,
    jti: JwtId,
    // Not in RFC 9068, but a token that has it must not be accepted earlier (RFC 7519 section 4.1.5)
    nbf: Option[NumericDate] = None,
    scope: Option[Scope] = None,
    cnf: Option[Confirmation] = None,
    authTime: Option[NumericDate] = None,
    acr: Option[String] = None,
    authorizationDetails: Option[UnreadMember] = None,
    act: Option[UnreadMember] = None
) derives CanEqual,
      JsonCodec
