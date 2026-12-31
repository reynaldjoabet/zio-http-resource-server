package resourceserver.model.introspection

import zio.json.{jsonField, jsonMemberNames, JsonCodec, JsonDecoder, SnakeCase}

import resourceserver.model.{RawClaims, UnreadMember}
import resourceserver.model.jose.NumericDate

// RFC 7662, OAuth 2.0 Token Introspection.

/**
  * Lenient representation of `cnf` inside an introspection response so malformed or inactive
  * responses still parse, while active responses are cross-checked strictly against the verified
  * JWT sender constraint.
  */
final case class IntrospectionConfirmation(
    jkt: Option[String] = None,
    @jsonField("x5t#S256") x5tS256: Option[String] = None
) derives CanEqual,
      JsonCodec

/**
  * What the authorization server knows about a token (section 2.2). Optional standard fields are
  * cross-checked against the verified JWT when present so post-issuance scope downgrades,
  * sender-constraint mismatches, or token substitutions are caught. Additional members can be
  * decoded lazily via [[decodeClaims]] when needed.
  *
  * @param active
  *   whether the token can be used now. False when it is unknown, expired, revoked or not for the
  *   caller
  * @param authorizationDetails
  *   as in [[resourceserver.model.token.AccessTokenClaims]]. The server can put it here and not in
  *   the token (RFC 9396 section 9.2)
  * @param act
  *   the same (RFC 8693 section 4.1)
  */
final case class IntrospectionResponse(
    active: Boolean,
    authorizationDetails: Option[UnreadMember] = None,
    act: Option[UnreadMember] = None,
    scope: Option[String] = None,
    clientId: Option[String] = None,
    tokenType: Option[String] = None,
    exp: Option[NumericDate] = None,
    sub: Option[String] = None,
    iss: Option[String] = None,
    jti: Option[String] = None,
    cnf: Option[IntrospectionConfirmation] = None,
    private[resourceserver] val rawClaims: RawClaims = RawClaims.Empty
) derives CanEqual {

  def decodeClaims[A: JsonDecoder]: Either[String, A] = rawClaims.decode[A]

  private[resourceserver] def withRawClaims(raw: RawClaims): IntrospectionResponse =
    copy(rawClaims = raw)

}

object IntrospectionResponse {

  @jsonMemberNames(SnakeCase)
  private final case class JsonPayload(
      active: Boolean,
      authorizationDetails: Option[UnreadMember] = None,
      act: Option[UnreadMember] = None,
      scope: Option[String] = None,
      clientId: Option[String] = None,
      tokenType: Option[String] = None,
      exp: Option[NumericDate] = None,
      sub: Option[String] = None,
      iss: Option[String] = None,
      jti: Option[String] = None,
      cnf: Option[IntrospectionConfirmation] = None
  ) derives JsonCodec

  given JsonCodec[IntrospectionResponse] =
    summon[JsonCodec[JsonPayload]].transform(
      payload =>
        IntrospectionResponse(
          active = payload.active,
          authorizationDetails = payload.authorizationDetails,
          act = payload.act,
          scope = payload.scope,
          clientId = payload.clientId,
          tokenType = payload.tokenType,
          exp = payload.exp,
          sub = payload.sub,
          iss = payload.iss,
          jti = payload.jti,
          cnf = payload.cnf
        ),
      response =>
        JsonPayload(
          active = response.active,
          authorizationDetails = response.authorizationDetails,
          act = response.act,
          scope = response.scope,
          clientId = response.clientId,
          tokenType = response.tokenType,
          exp = response.exp,
          sub = response.sub,
          iss = response.iss,
          jti = response.jti,
          cnf = response.cnf
        )
    )

}
