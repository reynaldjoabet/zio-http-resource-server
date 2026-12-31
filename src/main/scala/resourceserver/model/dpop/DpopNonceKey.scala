package resourceserver.model.dpop

import java.util.Base64

import javax.crypto.spec.SecretKeySpec
import javax.crypto.SecretKey

/**
  * The key that nonces are made and checked with. Whoever has it can make nonces for any time. A
  * class and not a refined type, so that it is not printed.
  */
final class DpopNonceKey private (private[resourceserver] val secret: SecretKey) {
  override def toString: String = "DpopNonceKey([redacted])"
}

object DpopNonceKey {

  /**
    * 32 random bytes as base64 or base64url text, for example from `openssl rand -base64 32`.
    */
  def either(text: String): Either[String, DpopNonceKey] =
    try {
      val bytes =
        Base64.getUrlDecoder.decode(text.trim.replace('+', '-').replace('/', '_'))
      if (bytes.length != 32) Left("Should be 32 bytes in base64")
      else if (bytes.distinct.length < 8) Left("Should be random")
      else Right(DpopNonceKey(SecretKeySpec(bytes, "HmacSHA256")))
    } catch { case _: IllegalArgumentException => Left("Should be 32 bytes in base64") }

}
