package resourceserver.model.introspection

import zio.json.{jsonMemberNames, JsonCodec, JsonDecoder, SnakeCase}

import resourceserver.model.{RawClaims, UnreadMember}

// RFC 7662, OAuth 2.0 Token Introspection.

/**
  * What the authorization server knows about a token (section 2.2). Additional members can be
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
    private[resourceserver] val rawClaims: RawClaims = RawClaims.Empty
) derives CanEqual {

  def decodeClaims[A: JsonDecoder]: Either[String, A] = rawClaims.decode[A]

  private[resourceserver] def withRawClaims(raw: RawClaims): IntrospectionResponse =
    copy(rawClaims = raw)

}

object IntrospectionResponse {

  @jsonMemberNames(SnakeCase)
  private final case class Wire(
      active: Boolean,
      authorizationDetails: Option[UnreadMember] = None,
      act: Option[UnreadMember] = None
  ) derives JsonCodec

  given JsonCodec[IntrospectionResponse] =
    summon[JsonCodec[Wire]].transform(
      wire => IntrospectionResponse(wire.active, wire.authorizationDetails, wire.act),
      response => Wire(response.active, response.authorizationDetails, response.act)
    )

}
