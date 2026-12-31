package resourceserver.model.dpop

import zio.json.JsonCodec

import io.github.iltotore.iron.zioJson.given
import resourceserver.model.*
import resourceserver.model.jose.*

/**
  * The claims of a DPoP proof (RFC 9449 section 4.2). Its `typ` header is
  * [[resourceserver.model.jose.JwtType.DpopProof]].
  *
  * @param jti
  *   names this proof, so that a server can refuse to take it twice
  * @param ath
  *   required with an access token
  * @param nonce
  *   required when the server asked for one
  */
final case class DpopProofClaims(
    jti: JwtId,
    htm: HttpMethod,
    htu: HttpTargetUri,
    iat: NumericDate,
    ath: Option[AccessTokenHash] = None,
    nonce: Option[DpopNonce] = None,
    exp: Option[NumericDate] = None,
    nbf: Option[NumericDate] = None
) derives CanEqual,
      JsonCodec
