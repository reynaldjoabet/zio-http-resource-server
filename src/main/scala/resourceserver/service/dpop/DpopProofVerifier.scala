package resourceserver.service.dpop

import java.net.{URI, URISyntaxException}
import java.nio.charset.StandardCharsets.US_ASCII
import java.security.{GeneralSecurityException, KeyFactory, MessageDigest, PublicKey, Signature}
import java.security.spec.{MGF1ParameterSpec, PSSParameterSpec, X509EncodedKeySpec}
import java.time.Instant
import java.util.{Base64, Locale}

import zio.*

import resourceserver.config.dpop.DpopProofConfig
import resourceserver.infra.BoundedCache
import resourceserver.model.dpop.{
  DpopNonce,
  DpopProof,
  DpopProofClaims,
  DpopReplayKey,
  HttpTargetUri,
  ReceivedRequest
}
import resourceserver.model.error.{AccessTokenError, AuthError, DpopProofError}
import resourceserver.model.jose.{
  JwkThumbprint,
  JwsAlgorithm,
  JwtType,
  SignatureProvider,
  SignedJwt
}
import resourceserver.model.token.AccessToken
import resourceserver.model.JsonReader
import resourceserver.repository.dpop.UsedProofRepository
import com.nimbusds.jose.crypto.impl.ECDSA
import com.nimbusds.jose.jwk.{ECKey, JWK, OctetKeyPair, RSAKey}
import com.nimbusds.jose.JOSEException

/**
  * Checks a DPoP proof that came with an access token, as RFC 9449 section 4.3 says. It must have a
  * nonce of ours (section 9).
  *
  * The authorization server gets proofs too, but never the same ones, because the client signs a
  * new proof for each request:
  *
  *   - To get or refresh a token (section 5), the proof names the token endpoint in `htu` and needs
  *     no `ath`. The authorization server binds the new token to the key of the proof (`cnf.jkt`,
  *     section 6.1).
  *   - To call this API (section 7), the proof names the address of the route in `htu` and the hash
  *     of the access token in `ath`. This server checks that the proof is signed with the key that
  *     the token is bound to.
  *
  * The client uses the same key for both, so a stolen access token is of no use without that key. A
  * proof for one server is refused by the other, because `htu` is different. Each server has its
  * own nonces and has to refuse used proofs itself: the authorization server never sees those that
  * are sent here.
  */
trait DpopProofVerifier {

  /**
    * The nonce for the client's next requests, when it needs a new one.
    *
    * @param proofHeaders
    *   the value of every `DPoP` header
    * @param expectedThumbprint
    *   the key that the access token is bound to
    */
  def verify(
      proofHeaders: List[String],
      receivedRequest: ReceivedRequest,
      accessToken: AccessToken,
      expectedThumbprint: JwkThumbprint
  ): IO[AuthError, Option[DpopNonce]]

}

object DpopProofVerifier {

  private val HeaderCacheMaxUnits      = 10_000L
  private val HeaderCacheTtl: Duration = 5.minutes

  private val Ed25519SpkiPrefix: Array[Byte] =
    Array(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00).map(_.toByte)

  private val Ps256Spec = PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)

  private val threadLocalEs256: ThreadLocal[Signature] =
    ThreadLocal.withInitial(() =>
      SignatureProvider.native.fold(Signature.getInstance("SHA256withECDSA"))(
        Signature.getInstance("SHA256withECDSA", _)
      )
    )

  /**
    * A validated DPoP JWS header: its parsed algorithm, key thumbprint, and pre-built JCA
    * [[PublicKey]]. Cached by exact base64url header text only after a valid signature check, so
    * repeat requests from the same client skip JWK JSON parsing, curve validation, thumbprint
    * hashing, and KeyFactory conversion while still verifying every proof's cryptographic
    * signature.
    */
  private final class VerifiedHeader(
      val algorithm: JwsAlgorithm,
      val thumbprint: JwkThumbprint,
      val publicKey: PublicKey
  ) {

    def verifySignature(compact: String, signatureDot: Int): Boolean =
      try {
        // Compact JWS has already passed the ASCII grammar. Feed only the signed prefix
        // to JCA, avoiding a second copy of the entire header and claims as a substring.
        val rawSig = Base64.getUrlDecoder.decode(compact.substring(signatureDot + 1))
        val bytes  = compact.getBytes(US_ASCII)
        algorithm match {
          case alg if alg == JwsAlgorithm.ES256 =>
            rawSig.length == 64 && {
              val derSig = ECDSA.transcodeSignatureToDER(rawSig)
              val sig    = threadLocalEs256.get
              sig.initVerify(publicKey)
              sig.update(bytes, 0, signatureDot)
              sig.verify(derSig)
            }
          case alg if alg == JwsAlgorithm.PS256 =>
            val sig = SignatureProvider.native.fold(Signature.getInstance("RSASSA-PSS"))(
              Signature.getInstance("RSASSA-PSS", _)
            )
            sig.setParameter(Ps256Spec)
            sig.initVerify(publicKey)
            sig.update(bytes, 0, signatureDot)
            sig.verify(rawSig)
          case _ =>
            val sig = Signature.getInstance("Ed25519")
            sig.initVerify(publicKey)
            sig.update(bytes, 0, signatureDot)
            sig.verify(rawSig)
        }
      } catch {
        case _: (JOSEException | GeneralSecurityException | IllegalArgumentException) => false
      }

  }

  def apply(
      dpopProofConfig: DpopProofConfig,
      nonceService: DpopNonceService,
      usedProofs: UsedProofRepository
  ): DpopProofVerifier = {
    val headerCache = newHeaderCache()
    LiveDpopProofVerifier(dpopProofConfig, nonceService, usedProofs, headerCache)
  }

  private def newHeaderCache() =
    BoundedCache.weighted[String, VerifiedHeader](HeaderCacheMaxUnits, HeaderCacheTtl)(
      (header, _) => header.length
    )

  def make(
      config: DpopProofConfig,
      nonceService: DpopNonceService,
      usedProofs: UsedProofRepository
  ): UIO[DpopProofVerifier] =
    ZIO.succeed(apply(config, nonceService, usedProofs))

  val layer: URLayer[
    DpopProofConfig & DpopNonceService & UsedProofRepository,
    DpopProofVerifier
  ] = ZLayer.scoped {
    for {
      config       <- ZIO.service[DpopProofConfig]
      nonceService <- ZIO.service[DpopNonceService]
      usedProofs   <- ZIO.service[UsedProofRepository]
      headerCache  <- ZIO.succeed(newHeaderCache())
      _            <- headerCache.observe("dpop_headers")
    } yield LiveDpopProofVerifier(config, nonceService, usedProofs, headerCache)
  }

  private final class LiveDpopProofVerifier(
      config: DpopProofConfig,
      nonceService: DpopNonceService,
      usedProofs: UsedProofRepository,
      headerCache: BoundedCache[String, VerifiedHeader]
  ) extends DpopProofVerifier {

    def verify(
        proofHeaders: List[String],
        receivedRequest: ReceivedRequest,
        accessToken: AccessToken,
        expectedThumbprint: JwkThumbprint
    ): IO[AuthError, Option[DpopNonce]] =
      for {
        now             <- Clock.instant
        dpopProofClaims <-
          ZIO.fromEither(
            checkProof(proofHeaders, receivedRequest, accessToken, expectedThumbprint, now)
          )
        nextNonce <- nonceService.check(dpopProofClaims.nonce).flatMap {
                       case DpopNonceService.CheckResult.Accepted(nextNonce) =>
                         ZIO.succeed(nextNonce)
                       case DpopNonceService.CheckResult.Refused(freshNonce) =>
                         ZIO.fail(AuthError.UseDpopNonce(freshNonce))
                     }
        // Last, so that a proof that is refused does not use up its `jti`
        isFirstUse <- usedProofs.recordIfUnused(
                        DpopReplayKey(expectedThumbprint, dpopProofClaims.jti),
                        expiresAt = proofExpiresAt(dpopProofClaims)
                      )
        _ <- ZIO.fail(AuthError.InvalidDpopProof(DpopProofError.Replayed)).unless(isFirstUse)
      } yield nextNonce

    private def checkProof(
        proofHeaders: List[String],
        receivedRequest: ReceivedRequest,
        accessToken: AccessToken,
        expectedThumbprint: JwkThumbprint,
        now: Instant
    ): Either[AuthError, DpopProofClaims] =
      for {
        dpopProof       <- singleProof(proofHeaders)
        dpopProofClaims <- verifySignatureAndDecodeClaims(dpopProof, expectedThumbprint)
        _               <- checkCondition(
               dpopProofClaims.ath.exists(ath =>
                 MessageDigest.isEqual(
                   (ath: String).getBytes(US_ASCII),
                   (accessToken.digest: String).getBytes(US_ASCII)
                 )
               ),
               DpopProofError.InvalidOrMissingAccessTokenHash
             )
        _ <-
          checkCondition(dpopProofClaims.htm == receivedRequest.method, DpopProofError.WrongMethod)
        _ <- checkCondition(
               isSameUri(dpopProofClaims.htu, receivedRequest.uri),
               DpopProofError.WrongUri
             )
        _ <- checkCondition(!now.isAfter(proofExpiresAt(dpopProofClaims)), DpopProofError.Expired)
        _ <- checkCondition(
               !dpopProofClaims.iat.isAfter(now.plusNanos(config.clockSkew.toNanos)),
               DpopProofError.NotYetValid
             )
        _ <- checkCondition(
               dpopProofClaims.exp.forall(now.minusNanos(config.clockSkew.toNanos).isBefore(_)),
               DpopProofError.Expired
             )
        _ <- checkCondition(
               dpopProofClaims.nbf.forall(!_.isAfter(now.plusNanos(config.clockSkew.toNanos))),
               DpopProofError.NotYetValid
             )
      } yield dpopProofClaims

    private def verifySignatureAndDecodeClaims(
        dpopProof: DpopProof,
        expectedThumbprint: JwkThumbprint
    ): Either[AuthError, DpopProofClaims] = {
      val compact   = dpopProof.value
      val dot1      = compact.indexOf('.')
      val dot2      = compact.indexOf('.', dot1 + 1)
      val headerB64 = compact.substring(0, dot1)

      headerCache.get(headerB64) match {
        case Some(cachedHeader) =>
          for {
            // Before the signature, so that the server only calculates with a key that the token names
            _ <- Either.cond(
                   cachedHeader.thumbprint == expectedThumbprint,
                   (),
                   AuthError.InvalidToken(AccessTokenError.KeyBindingMismatch)
                 )
            _ <- checkCondition(
                   cachedHeader.verifySignature(compact, dot2),
                   DpopProofError.BadSignature
                 )
            payloadBytes <- decodeBase64Url(compact.substring(dot1 + 1, dot2))
            claims       <- JsonReader
                        .read[DpopProofClaims](payloadBytes)
                        .left
                        .map(text => invalid(DpopProofError.InvalidClaims(text)))
          } yield claims

        case None =>
          for {
            signedJwt <- SignedJwt.read(compact).toRight(invalid(DpopProofError.Malformed))
            _         <- checkCondition(signedJwt.hasType(JwtType.DpopProof), DpopProofError.WrongType)
            alg       <- signedJwt.allowedAlgorithm
                     .filter(config.algorithms.contains)
                     .toRight(invalid(DpopProofError.AlgorithmNotAllowed))
            key <-
              signedJwt.embeddedKey
                .filter(!_.isPrivate)
                .toRight(invalid(DpopProofError.InvalidOrMissingJwk))
            _ <- checkCondition(signedJwt.canBeVerifiedBy(key), DpopProofError.BadSignature)
            // Before the signature, so that the server only calculates with a key that the token names
            keyThumbprint = thumbprint(key)
            _            <- Either.cond(
                   keyThumbprint == expectedThumbprint,
                   (),
                   AuthError.InvalidToken(AccessTokenError.KeyBindingMismatch)
                 )
            verifiedHeader <- buildVerifiedHeader(alg, keyThumbprint, key)
            _              <- checkCondition(
                   verifiedHeader.verifySignature(compact, dot2),
                   DpopProofError.BadSignature
                 )
            // Cache only after the signature succeeded, so unverified headers cannot fill the cache
            _                = headerCache.put(headerB64, verifiedHeader)
            dpopProofClaims <-
              signedJwt
                .claims[DpopProofClaims]
                .left
                .map(text => invalid(DpopProofError.InvalidClaims(text)))
          } yield dpopProofClaims
      }
    }

    private def decodeBase64Url(text: String): Either[AuthError, Array[Byte]] =
      try Right(Base64.getUrlDecoder.decode(text))
      catch { case _: IllegalArgumentException => Left(invalid(DpopProofError.Malformed)) }

    private def buildVerifiedHeader(
        algorithm: JwsAlgorithm,
        keyThumbprint: JwkThumbprint,
        key: JWK
    ): Either[AuthError, VerifiedHeader] =
      try {
        val publicKeyOpt: Option[PublicKey] = key match {
          case ec: ECKey          => Some(ec.toECPublicKey)
          case rsa: RSAKey        => Some(rsa.toRSAPublicKey)
          case pair: OctetKeyPair =>
            val point = pair.getX.decode
            Option.when(point.length == 32)(
              KeyFactory
                .getInstance("Ed25519")
                .generatePublic(X509EncodedKeySpec(Ed25519SpkiPrefix ++ point))
            )
          case _ => None
        }
        publicKeyOpt
          .map(VerifiedHeader(algorithm, keyThumbprint, _))
          .toRight(invalid(DpopProofError.BadSignature))
      } catch {
        case _: (JOSEException | GeneralSecurityException) =>
          Left(invalid(DpopProofError.BadSignature))
      }

    private def singleProof(proofHeaders: List[String]): Either[AuthError, DpopProof] =
      proofHeaders match {
        case Nil           => Left(invalid(DpopProofError.Missing))
        case header :: Nil =>
          DpopProof.either(header).left.map(_ => invalid(DpopProofError.Malformed))
        case _ => Left(invalid(DpopProofError.MultipleProofs))
      }

    /**
      * The last moment at which the proof is accepted.
      */
    private def proofExpiresAt(dpopProofClaims: DpopProofClaims): Instant =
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
    ): Boolean = {
      val sent     = sentHttpTargetUri: String
      val expected = expectedHttpTargetUri: String
      (sent == expected && sent.indexOf('@') < 0) ||
      normalize(sentHttpTargetUri).exists(normalize(expectedHttpTargetUri).contains)
    }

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
      val normalizedUri = URI(normalizePercentEncoding(uri)).normalize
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

  private def normalizePercentEncoding(uri: String): String =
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
