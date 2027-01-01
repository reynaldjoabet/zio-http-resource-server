package resourceserver.model.token

import zio.json.{jsonMemberNames, JsonCodec, JsonDecoder, SnakeCase}

import resourceserver.model.{ClientId, Issuer, OAuthScope, RawClaims, UnreadMember}
import io.github.iltotore.iron.zioJson.given
import resourceserver.model.jose.*

/**
  * The claims of an access token that is a JWT (RFC 9068 section 2.2). Its `typ` header is
  * [[resourceserver.model.jose.JwtType.AccessToken]].
  *
  * Additional custom claims can be decoded lazily from a verified token using
  * [[decodeTokenClaims]], and additional claims returned by token introspection using
  * [[decodeIntrospectionClaims]].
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
  *   what the token allows, more exactly than its scope (RFC 9396), such as only one account.
  *   Refused by default unless [[TokenClaimsPolicy.allowAuthorizationDetails]] is enabled
  * @param act
  *   who acts for the user (RFC 8693 section 4.1). Refused by default unless
  *   [[TokenClaimsPolicy.allowAct]] is enabled
  */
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
    scope: Option[OAuthScope] = None,
    cnf: Option[Confirmation] = None,
    authTime: Option[NumericDate] = None,
    acr: Option[String] = None,
    authorizationDetails: Option[UnreadMember] = None,
    act: Option[UnreadMember] = None,
    private[resourceserver] val rawTokenClaims: RawClaims = RawClaims.Empty,
    private[resourceserver] val rawIntrospectionClaims: RawClaims = RawClaims.Empty
) derives CanEqual {

  /**
    * Decodes custom claims from the verified access token payload through
    * [[resourceserver.model.JsonReader]].
    */
  def decodeTokenClaims[A: JsonDecoder]: Either[String, A] = rawTokenClaims.decode[A]

  /**
    * Decodes custom claims from the authorization server's introspection response through
    * [[resourceserver.model.JsonReader]].
    */
  def decodeIntrospectionClaims[A: JsonDecoder]: Either[String, A] =
    rawIntrospectionClaims.decode[A]

  private[resourceserver] def withRawTokenClaims(raw: RawClaims): AccessTokenClaims =
    copy(rawTokenClaims = raw)

  private[resourceserver] def withRawIntrospectionClaims(raw: RawClaims): AccessTokenClaims =
    copy(rawIntrospectionClaims = raw)

}

object AccessTokenClaims {

  @jsonMemberNames(SnakeCase)
  private final case class JsonPayload(
      iss: Issuer,
      exp: NumericDate,
      aud: Audience,
      sub: Subject,
      clientId: ClientId,
      iat: NumericDate,
      jti: JwtId,
      nbf: Option[NumericDate] = None,
      scope: Option[String] = None,
      cnf: Option[Confirmation] = None,
      authTime: Option[NumericDate] = None,
      acr: Option[String] = None,
      authorizationDetails: Option[UnreadMember] = None,
      act: Option[UnreadMember] = None
  ) derives JsonCodec

  // Some authorization servers (including Keycloak) emit `"scope": ""` when no scopes were granted.
  // Treat empty scope as absent so routes respond with 403 insufficient_scope instead of 401 invalid_token.
  private def decodeScope(raw: Option[String]): Either[String, Option[OAuthScope]] = raw match {
    case None | Some("") => Right(None)
    case Some(text)      => OAuthScope.either(text).left.map(err => s".scope($err)").map(Some(_))
  }

  given JsonCodec[AccessTokenClaims] =
    summon[JsonCodec[JsonPayload]].transformOrFail(
      payload =>
        decodeScope(payload.scope).map(scope =>
          AccessTokenClaims(
            iss = payload.iss,
            exp = payload.exp,
            aud = payload.aud,
            sub = payload.sub,
            clientId = payload.clientId,
            iat = payload.iat,
            jti = payload.jti,
            nbf = payload.nbf,
            scope = scope,
            cnf = payload.cnf,
            authTime = payload.authTime,
            acr = payload.acr,
            authorizationDetails = payload.authorizationDetails,
            act = payload.act
          )
        ),
      claims =>
        JsonPayload(
          iss = claims.iss,
          exp = claims.exp,
          aud = claims.aud,
          sub = claims.sub,
          clientId = claims.clientId,
          iat = claims.iat,
          jti = claims.jti,
          nbf = claims.nbf,
          scope = claims.scope.map(_.render),
          cnf = claims.cnf,
          authTime = claims.authTime,
          acr = claims.acr,
          authorizationDetails = claims.authorizationDetails,
          act = claims.act
        )
    )

}
