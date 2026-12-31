package resourceserver.model.jose

import java.security.{GeneralSecurityException, KeyFactory, Signature}
import java.security.spec.X509EncodedKeySpec
import java.text.ParseException
import java.util.Base64

import zio.json.ast.Json
import zio.json.JsonDecoder

import com.nimbusds.jose.{JOSEException, JWSObject, JWSVerifier}
import com.nimbusds.jose.crypto.{ECDSAVerifier, RSASSAVerifier}
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, KeyOperation, KeyUse, OctetKeyPair, RSAKey}
import resourceserver.model.{JsonReader, RawClaims}

/**
  * A signed JWT that was read. Nothing in it can be trusted before [[isVerifiedBy]] is true for a
  * key that is trusted.
  */
final class SignedJwt private (jws: JWSObject) {

  private val header = jws.getHeader

  /**
    * None for an algorithm that the FAPI 2.0 Security Profile does not allow.
    */
  val allowedAlgorithm: Option[JwsAlgorithm] =
    JwsAlgorithm.option(header.getAlgorithm.getName).filter(_.isAllowedByFapi2)

  /**
    * The `kid`, as it was sent: it is only compared with those of the keys we have.
    */
  val keyId: Option[String] = Option(header.getKeyID)

  /**
    * The `jwk`: a key that the sender chose.
    */
  val embeddedKey: Option[JWK] = Option(header.getJWK)

  def hasType(expectedJwtType: JwtType): Boolean =
    Option(header.getType)
      .flatMap(headerType => JwtType.option(headerType.getType))
      .exists(_.sameAs(expectedJwtType))

  def claims[A: JsonDecoder]: Either[String, A] = JsonReader.read[A](jws.getPayload.toBytes)

  private[resourceserver] def claimsWithRaw[A: JsonDecoder]: Either[String, (A, RawClaims)] = {
    val bytes = jws.getPayload.toBytes
    JsonReader.read[A](bytes).map(_ -> RawClaims.of(bytes))
  }

  /**
    * Whether the key is of the right kind for the algorithm and is not reserved for something else.
    * Its kind, and not only the header, decides how a signature is checked. RSA keys have at least
    * 2048 bits (FAPI 2.0 section 5.4.1). The upper limits are our own: the sender of a DPoP proof
    * chooses its key, and one with a long exponent takes 100 times as long to check.
    */
  def canBeVerifiedBy(key: JWK): Boolean = {
    val keyMatchesAlgorithm = (allowedAlgorithm, key) match {
      case (Some(JwsAlgorithm.PS256), rsa: RSAKey)                               => SignedJwt.hasAcceptedSize(rsa)
      case (Some(JwsAlgorithm.ES256), ec: ECKey)                                 => ec.getCurve.equals(Curve.P_256)
      case (Some(JwsAlgorithm.Ed25519 | JwsAlgorithm.EdDSA), pair: OctetKeyPair) =>
        pair.getCurve.equals(Curve.Ed25519)
      case _ => false
    }
    keyMatchesAlgorithm &&
    Option(key.getKeyUse).forall(_.equals(KeyUse.SIGNATURE)) &&
    Option(key.getKeyOperations).forall(_.contains(KeyOperation.VERIFY)) &&
    Option(key.getAlgorithm).forall(_.getName == header.getAlgorithm.getName)
  }

  def isVerifiedBy(key: JWK): Boolean =
    canBeVerifiedBy(key) && {
      try
        key match {
          case rsa: RSAKey        => check(RSASSAVerifier(rsa.toRSAPublicKey))
          case ec: ECKey          => check(ECDSAVerifier(ec.toECPublicKey))
          case pair: OctetKeyPair => checkEd25519(pair)
          case _                  => false
        }
      catch { case _: (JOSEException | GeneralSecurityException) => false }
    }

  private def check(verifier: JWSVerifier): Boolean = {
    SignatureProvider.native.foreach(verifier.getJCAContext.setProvider)
    jws.verify(verifier)
  }

  /**
    * With the JDK, because Nimbus needs another library for this algorithm.
    */
  private def checkEd25519(key: OctetKeyPair): Boolean = {
    val point = key.getX.decode
    point.length == 32 && {
      val signature = Signature.getInstance("Ed25519")
      signature.initVerify(
        KeyFactory
          .getInstance("Ed25519")
          .generatePublic(X509EncodedKeySpec(SignedJwt.Ed25519SpkiPrefix ++ point))
      )
      signature.update(jws.getSigningInput)
      signature.verify(jws.getSignature.decode)
    }
  }

}

object SignedJwt {

  private val MinRSABits      = 2048
  private val MaxRSABits      = 8192
  private val MaxExponentBits = 64 // 65537, which nearly all keys have, needs 17

  private[resourceserver] def hasAcceptedSize(key: RSAKey): Boolean =
    key.size >= MinRSABits && key.size <= MaxRSABits &&
      key.getPublicExponent.decodeToBigInteger.bitLength <= MaxExponentBits

  /**
    * What comes before the 32 bytes of an Ed25519 public key in its X.509 form (RFC 8410 section
    * 4).
    */
  private val Ed25519SpkiPrefix: Array[Byte] =
    Array(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00).map(_.toByte)

  /**
    * None for a text that is not a signed JWT, for one with a `crit` header (RFC 7515 section
    * 4.1.11), or for a header with invalid UTF-8, excessive nesting, huge numbers, trailing text,
    * or duplicate JSON keys (RFC 7515 section 4).
    */
  def read(text: String): Option[SignedJwt] =
    if (!hasValidHeaderJson(text)) None
    else
      try
        Option(JWSObject.parse(text))
          .filter(_.getHeader.getCriticalParams == null)
          .map(SignedJwt(_))
      catch { case _: (ParseException | IllegalArgumentException) => None }

  /**
    * Validates the JWS header JSON before handing it to Nimbus/Gson, preventing stack overflow on
    * deeply nested headers and rejecting duplicate header parameter names (RFC 7515 section 4).
    */
  private def hasValidHeaderJson(compact: String): Boolean = {
    val dot = compact.indexOf('.')
    if (dot <= 0) false
    else
      try {
        val headerBytes = Base64.getUrlDecoder.decode(compact.substring(0, dot))
        JsonReader.readTree(headerBytes) match {
          case Right(obj: Json.Obj) => hasUniqueKeys(obj)
          case _                    => false
        }
      } catch { case _: IllegalArgumentException => false }
  }

  private def hasUniqueKeys(json: Json): Boolean = json match {
    case Json.Obj(fields) =>
      val seen = scala.collection.mutable.HashSet.empty[String]
      fields.forall((name, value) => seen.add(name) && hasUniqueKeys(value))
    case Json.Arr(elements) => elements.forall(hasUniqueKeys)
    case _                  => true
  }

}
