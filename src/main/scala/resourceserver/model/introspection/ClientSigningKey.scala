package resourceserver.model.introspection

import java.text.ParseException

import com.nimbusds.jose.{JWSAlgorithm, JWSSigner}
import com.nimbusds.jose.crypto.{ECDSASigner, RSASSASigner}
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, RSAKey}

/**
  * The private key with which this API proves to the authorization server who it is. A class and
  * not a refined type, so that it is not printed.
  */
final class ClientSigningKey private (
    private[resourceserver] val algorithm: JWSAlgorithm,
    private[resourceserver] val signer: JWSSigner,
    private[resourceserver] val keyId: Option[String]
) {
  override def toString: String = "ClientSigningKey([redacted])"
}

object ClientSigningKey {

  /**
    * A private JWK, for ES256 or PS256: algorithms that the FAPI 2.0 Security Profile (section
    * 5.4.1) allows.
    */
  def either(json: String): Either[String, ClientSigningKey] =
    try
      JWK.parse(json) match {
        case key if !key.isPrivate                        => Left("Should be a private key")
        case ec: ECKey if ec.getCurve.equals(Curve.P_256) =>
          Right(new ClientSigningKey(JWSAlgorithm.ES256, ECDSASigner(ec), id(ec)))
        case rsa: RSAKey if rsa.size >= 2048 =>
          Right(new ClientSigningKey(JWSAlgorithm.PS256, RSASSASigner(rsa), id(rsa)))
        case _ => Left("Should be an EC key on P-256, or an RSA key of at least 2048 bits")
      }
    catch {
      // Its message can contain the key
      case _: (ParseException | IllegalArgumentException) => Left("Should be a JWK")
    }

  private def id(key: JWK): Option[String] = Option(key.getKeyID)

}
