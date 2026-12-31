package resourceserver.model.introspection

import java.security.{KeyFactory, PrivateKey, Signature}
import java.security.spec.PKCS8EncodedKeySpec
import java.text.ParseException

import com.nimbusds.jose.{JOSEException, JWSAlgorithm, JWSHeader, JWSObject, JWSSigner, Payload}
import com.nimbusds.jose.crypto.{ECDSASigner, RSASSASigner}
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, KeyOperation, KeyUse, OctetKeyPair, RSAKey}
import com.nimbusds.jose.util.Base64URL
import resourceserver.model.jose.SignatureProvider

/**
  * The private key with which this API proves to the authorization server who it is. A class and
  * not a refined type, so that it is not printed.
  */
final class ClientSigningKey private (
    private[resourceserver] val algorithm: JWSAlgorithm,
    private val signMessage: (JWSHeader, Payload) => String,
    private[resourceserver] val keyId: Option[String]
) {

  private[resourceserver] def sign(header: JWSHeader, payload: Payload): String =
    signMessage(header, payload)

  override def toString: String = "ClientSigningKey([redacted])"

}

object ClientSigningKey {

  private val MinRSABits      = 2048
  private val MaxRSABits      = 8192
  private val MaxExponentBits = 64

  /**
    * What comes before the 32 bytes of an Ed25519 private key in its PKCS#8 form (RFC 8410 section
    * 7).
    */
  private val Ed25519Pkcs8Prefix: Array[Byte] =
    Array(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
      0x20).map(_.toByte)

  /**
    * A private JWK for ES256, PS256, or Ed25519/EdDSA: algorithms that the FAPI 2.0 Security
    * Profile (section 5.4.1) allows.
    */
  def either(json: String): Either[String, ClientSigningKey] =
    try
      JWK.parse(json) match {
        case key if !key.isPrivate                                            => Left("Should be a private key")
        case key if !Option(key.getKeyUse).forall(_.equals(KeyUse.SIGNATURE)) =>
          Left("Should be a signing key")
        case key if !Option(key.getKeyOperations).forall(_.contains(KeyOperation.SIGN)) =>
          Left("Should be a signing key")
        case ec: ECKey if ec.getCurve.equals(Curve.P_256) =>
          checkAlg(ec, JWSAlgorithm.ES256).map(_ =>
            ClientSigningKey(
              JWSAlgorithm.ES256,
              nimbusSign(withNativeProvider(ECDSASigner(ec))),
              id(ec)
            )
          )
        case rsa: RSAKey if hasAcceptedRsaSize(rsa) =>
          checkAlg(rsa, JWSAlgorithm.PS256).map(_ =>
            ClientSigningKey(
              JWSAlgorithm.PS256,
              nimbusSign(withNativeProvider(RSASSASigner(rsa))),
              id(rsa)
            )
          )
        case pair: OctetKeyPair if pair.getCurve.equals(Curve.Ed25519) =>
          ed25519Key(pair)
        case _ =>
          Left(
            "Should be an EC key on P-256, an Ed25519 key, or an RSA key of 2048 to 8192 bits"
          )
      }
    catch {
      // Its message can contain the key
      case _: (ParseException | IllegalArgumentException | JOSEException) => Left("Should be a JWK")
    }

  private def hasAcceptedRsaSize(key: RSAKey): Boolean =
    key.size >= MinRSABits && key.size <= MaxRSABits &&
      key.getPublicExponent.decodeToBigInteger.bitLength <= MaxExponentBits

  private def checkAlg(key: JWK, expected: JWSAlgorithm): Either[String, Unit] =
    Either.cond(
      Option(key.getAlgorithm).forall(_.getName == expected.getName),
      (),
      s"Key algorithm should be ${expected.getName}"
    )

  private def withNativeProvider(signer: JWSSigner): JWSSigner = {
    SignatureProvider.native.foreach(signer.getJCAContext.setProvider)
    signer
  }

  private def nimbusSign(signer: JWSSigner)(header: JWSHeader, payload: Payload): String = {
    val jws = JWSObject(header, payload)
    jws.sign(signer)
    jws.serialize
  }

  private def ed25519Key(pair: OctetKeyPair): Either[String, ClientSigningKey] = {
    val algorithmResult = Option(pair.getAlgorithm).map(_.getName) match {
      case None | Some("EdDSA") => Right(JWSAlgorithm.EdDSA)
      case Some("Ed25519")      => Right(JWSAlgorithm.parse("Ed25519"))
      case Some(_)              => Left("Key algorithm should be EdDSA or Ed25519")
    }
    for {
      algorithm <- algorithmResult
      rawD      <- Option(pair.getD).map(_.decode).filter(_.length == 32).toRight("Should be a JWK")
      privateKey = KeyFactory
                     .getInstance("Ed25519")
                     .generatePrivate(PKCS8EncodedKeySpec(Ed25519Pkcs8Prefix ++ rawD))
    } yield ClientSigningKey(algorithm, ed25519Sign(privateKey), id(pair))
  }

  private def ed25519Sign(privateKey: PrivateKey)(header: JWSHeader, payload: Payload): String = {
    val signingInput = s"${header.toBase64URL}.${payload.toBase64URL}"
    val signature    = Signature.getInstance("Ed25519")
    signature.initSign(privateKey)
    signature.update(signingInput.getBytes(java.nio.charset.StandardCharsets.US_ASCII))
    s"$signingInput.${Base64URL.encode(signature.sign)}"
  }

  private def id(key: JWK): Option[String] = Option(key.getKeyID)

}
