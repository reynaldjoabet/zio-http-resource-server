package resourceserver.service.dpop

import java.net.{URI, URISyntaxException}
import java.time.Instant
import java.util.Locale

import zio.{Clock, IO, URLayer, ZIO, ZLayer}

import resourceserver.config.dpop.DpopProofConfig
import resourceserver.model.dpop.{
  AccessTokenHash,
  DpopNonce,
  DpopProof,
  DpopProofClaims,
  HttpTargetUri,
  ProofId,
  ReceivedRequest
}
import resourceserver.model.error.{AccessTokenError, AuthError, DpopProofError}
import resourceserver.model.jose.{JwkThumbprint, JwtType, SignedJwt}
import resourceserver.model.token.AccessToken
import resourceserver.repository.dpop.UsedProofRepository
import com.nimbusds.jose.jwk.JWK

/**
  * Checks a DPoP proof that came with an access token, as RFC 9449 section 4.3 says. It must have a
  * nonce of ours (section 9).
  */
trait DpopProofVerifier {

  /**
    * The nonce for the client's next requests, when it needs a new one.
    *
    * @param proofHeaders
    *   the value of every `DPoP` header
    * @param boundTo
    *   the key that the access token is bound to
    */
  def verify(
      proofHeaders: List[String],
      receivedRequest: ReceivedRequest,
      accessToken: AccessToken,
      boundTo: JwkThumbprint
  ): IO[AuthError, Option[DpopNonce]]

}

object DpopProofVerifier {

  def apply(
      dpopProofConfig: DpopProofConfig,
      nonceService: DpopNonceService,
      usedProofs: UsedProofRepository
  ): DpopProofVerifier = LiveDpopProofVerifier(dpopProofConfig, nonceService, usedProofs)

  val layer: URLayer[
    DpopProofConfig & DpopNonceService & UsedProofRepository,
    DpopProofVerifier
  ] = ZLayer.fromFunction(DpopProofVerifier(_, _, _))

  private final class LiveDpopProofVerifier(
      config: DpopProofConfig,
      nonceService: DpopNonceService,
      usedProofs: UsedProofRepository
  ) extends DpopProofVerifier {

    def verify(
        proofHeaders: List[String],
        receivedRequest: ReceivedRequest,
        accessToken: AccessToken,
        boundTo: JwkThumbprint
    ): IO[AuthError, Option[DpopNonce]] =
      for {
        now             <- Clock.instant
        dpopProofClaims <-
          ZIO.fromEither(checkProof(proofHeaders, receivedRequest, accessToken, boundTo, now))
        nextNonce <- nonceService.check(dpopProofClaims.nonce).flatMap {
                       case DpopNonceService.CheckResult.Accepted(nextNonce) =>
                         ZIO.succeed(nextNonce)
                       case DpopNonceService.CheckResult.Refused(freshNonce) =>
                         ZIO.fail(AuthError.UseDpopNonce(freshNonce))
                     }
        // Last, so that a proof that is refused does not use up its `jti`
        isFirstUse <- usedProofs.markUsed(
                        ProofId(boundTo, dpopProofClaims.jti),
                        until = acceptedUntil(dpopProofClaims)
                      )
        _ <- ZIO.fail(AuthError.InvalidDpopProof(DpopProofError.AlreadyUsed)).unless(isFirstUse)
      } yield nextNonce

    private def checkProof(
        proofHeaders: List[String],
        receivedRequest: ReceivedRequest,
        accessToken: AccessToken,
        boundTo: JwkThumbprint,
        now: Instant
    ): Either[AuthError, DpopProofClaims] =
      for {
        dpopProof <- singleProof(proofHeaders)
        message   <- SignedJwt.read(dpopProof.value).toRight(invalid(DpopProofError.Malformed))
        _         <- checkCondition(message.hasType(JwtType.DpopProof), DpopProofError.WrongType)
        _         <- checkCondition(message.algorithm.isDefined, DpopProofError.AlgorithmNotAllowed)
        key       <- message.embeddedKey.filter(!_.isPrivate).toRight(invalid(DpopProofError.NoPublicKey))
        _         <- checkCondition(message.canBeSignedBy(key), DpopProofError.BadSignature)
        // Before the signature, so that the server only calculates with a key that the token names
        _ <- Either.cond(
               thumbprint(key) == boundTo,
               (),
               AuthError.InvalidToken(AccessTokenError.BoundToOtherKey)
             )
        _               <- checkCondition(message.isSignedBy(key), DpopProofError.BadSignature)
        dpopProofClaims <-
          message
            .claims[DpopProofClaims]
            .left
            .map(text => invalid(DpopProofError.InvalidClaims(text)))
        _ <- checkCondition(
               dpopProofClaims.ath.contains(AccessTokenHash.of(accessToken)),
               DpopProofError.OtherToken
             )
        _ <-
          checkCondition(dpopProofClaims.htm == receivedRequest.method, DpopProofError.OtherMethod)
        _ <- checkCondition(
               isSameUri(dpopProofClaims.htu, receivedRequest.uri),
               DpopProofError.OtherUri
             )
        _ <- checkCondition(!now.isAfter(acceptedUntil(dpopProofClaims)), DpopProofError.TooOld)
        _ <- checkCondition(
               !dpopProofClaims.iat.isAfter(now.plusNanos(config.clockSkew.toNanos)),
               DpopProofError.InTheFuture
             )
      } yield dpopProofClaims

    private def singleProof(proofHeaders: List[String]): Either[AuthError, DpopProof] =
      proofHeaders match {
        case Nil           => Left(invalid(DpopProofError.Missing))
        case header :: Nil =>
          DpopProof.either(header).left.map(_ => invalid(DpopProofError.Malformed))
        case _ => Left(invalid(DpopProofError.Several))
      }

    /**
      * The last moment at which the proof is accepted.
      */
    private def acceptedUntil(dpopProofClaims: DpopProofClaims): Instant =
      dpopProofClaims.iat.plusNanos(config.maxAge.toNanos)

    private def checkCondition(condition: Boolean, error: DpopProofError): Either[AuthError, Unit] =
      Either.cond(condition, (), invalid(error))

    private def invalid(dpopProofError: DpopProofError): AuthError =
      AuthError.InvalidDpopProof(dpopProofError)

    // SHA-256 as base64url text without padding, which is the rule of the type
    private def thumbprint(key: JWK): JwkThumbprint =
      JwkThumbprint.assume(key.computeThumbprint("SHA-256").toString)

    private def isSameUri(
        sentHttpTargetUri: HttpTargetUri,
        expectedHttpTargetUri: HttpTargetUri
    ): Boolean =
      normalize(sentHttpTargetUri)
        .exists(normalize(expectedHttpTargetUri).contains)

  }

  private val Encoded = "%([0-9A-Fa-f]{2})".r

  /**
    * The same text for addresses that mean the same (RFC 3986 sections 6.2.2 and 6.2.3): scheme and
    * host in lower case, no default port, `/` for an empty path, no `.` and `..`, and only those
    * characters encoded that need it. The case of the path matters. None for an address that cannot
    * be read.
    */
  private def normalize(uri: HttpTargetUri): Option[String] =
    try {
      val normalizedUri = URI(decodeUnreserved(uri)).normalize
      for {
        scheme <- Option(normalizedUri.getScheme).map(_.toLowerCase(Locale.ROOT))
        host   <- Option(normalizedUri.getHost).map(_.toLowerCase(Locale.ROOT))
        if Option(normalizedUri.getRawUserInfo).isEmpty
      } yield {
        val isDefaultPort =
          normalizedUri.getPort == -1 || normalizedUri.getPort == (if (scheme == "https") 443
                                                                   else 80)
        val port = if (isDefaultPort) "" else s":${normalizedUri.getPort}"
        val path = Option(normalizedUri.getRawPath).filter(_.nonEmpty).getOrElse("/")
        s"$scheme://$host$port$path"
      }
    } catch { case _: URISyntaxException => None }

  private def decodeUnreserved(uri: String): String =
    Encoded.replaceAllIn(
      uri,
      percentEscape => {
        val char       = Integer.parseInt(percentEscape.group(1), 16).toChar
        val unreserved =
          (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') ||
            "-._~".indexOf(char.toInt) >= 0
        if (unreserved) char.toString else f"%%${char.toInt}%02X"
      }
    )

}
