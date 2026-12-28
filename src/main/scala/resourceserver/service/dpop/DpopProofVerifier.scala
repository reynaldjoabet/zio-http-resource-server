package resourceserver.service.dpop

import java.net.{URI, URISyntaxException}
import java.nio.charset.StandardCharsets.US_ASCII
import java.security.MessageDigest
import java.time.Instant
import java.util.{Base64, Locale}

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
        _         <- require(message.hasType(JwtType.DpopProof), DpopProofError.WrongType)
        _         <- require(message.algorithm.isDefined, DpopProofError.AlgorithmNotAllowed)
        key       <- message.embeddedKey.filter(!_.isPrivate).toRight(invalid(DpopProofError.NoPublicKey))
        _         <- require(message.canBeSignedBy(key), DpopProofError.BadSignature)
        // Before the signature, so that the server only calculates with a key that the token names
        _ <- Either.cond(
               thumbprint(key) == boundTo,
               (),
               AuthError.InvalidToken(AccessTokenError.BoundToOtherKey)
             )
        _               <- require(message.isSignedBy(key), DpopProofError.BadSignature)
        dpopProofClaims <-
          message
            .claims[DpopProofClaims]
            .left
            .map(text => invalid(DpopProofError.InvalidClaims(text)))
        _ <- require(dpopProofClaims.ath.contains(hash(accessToken)), DpopProofError.OtherToken)
        _ <- require(dpopProofClaims.htm == receivedRequest.method, DpopProofError.OtherMethod)
        _ <- require(isSameUri(dpopProofClaims.htu, receivedRequest.uri), DpopProofError.OtherUri)
        _ <- require(!now.isAfter(acceptedUntil(dpopProofClaims)), DpopProofError.TooOld)
        _ <- require(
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

    private def require(valid: Boolean, dpopProofError: DpopProofError): Either[AuthError, Unit] =
      Either.cond(valid, (), invalid(dpopProofError))

    private def invalid(dpopProofError: DpopProofError): AuthError =
      AuthError.InvalidDpopProof(dpopProofError)

    // Both are SHA-256 as base64url text without padding, which is the rule of the two types

    private def thumbprint(key: JWK): JwkThumbprint =
      JwkThumbprint.assume(key.computeThumbprint("SHA-256").toString)

    private def hash(accessToken: AccessToken): AccessTokenHash =
      AccessTokenHash.assume(
        Base64.getUrlEncoder.withoutPadding.encodeToString(
          MessageDigest.getInstance("SHA-256").digest(accessToken.value.getBytes(US_ASCII))
        )
      )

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
      val read = URI(decodeUnreserved(uri)).normalize
      for {
        scheme <- Option(read.getScheme).map(_.toLowerCase(Locale.ROOT))
        host   <- Option(read.getHost).map(_.toLowerCase(Locale.ROOT))
        if Option(read.getRawUserInfo).isEmpty
      } yield {
        val isDefaultPort =
          read.getPort == -1 || read.getPort == (if (scheme == "https") 443 else 80)
        val port = if (isDefaultPort) "" else s":${read.getPort}"
        val path = Option(read.getRawPath).filter(_.nonEmpty).getOrElse("/")
        s"$scheme://$host$port$path"
      }
    } catch { case _: URISyntaxException => None }

  private def decodeUnreserved(uri: String): String =
    Encoded.replaceAllIn(
      uri,
      found => {
        val char       = Integer.parseInt(found.group(1), 16).toChar
        val unreserved =
          (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') ||
            "-._~".indexOf(char.toInt) >= 0
        if (unreserved) char.toString else f"%%${char.toInt}%02X"
      }
    )

}
