package resourceserver.service.dpop

import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.ByteBuffer
import java.security.{GeneralSecurityException, SecureRandom}
import java.time.Instant
import java.util.Base64

import zio.{Clock, UIO, URLayer, ZIO, ZLayer}

import resourceserver.config.dpop.DpopNonceConfig
import resourceserver.model.dpop.{DpopNonce, DpopNonceKey}
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.Cipher

/**
  * The nonces that a client has to put in its proofs (RFC 9449 sections 8 and 9). Without them, a
  * proof could be made long before it is used, by someone who can use the client's key for a
  * moment.
  *
  * A nonce can be used more than once in its lifetime. That a proof is used once is the task of
  * [[resourceserver.repository.dpop.UsedProofRepository]].
  */
trait DpopNonceService {

  /**
    * A client keeps its nonce until it gets another one (RFC 9449 section 8.2). It gets one after
    * half of the lifetime, so a client that calls often enough is never refused for its nonce.
    */
  def check(presented: Option[DpopNonce]): UIO[DpopNonceService.CheckResult]
}

object DpopNonceService {

  enum CheckResult derives CanEqual {

    /**
      * @param next
      *   the nonce for the client's next requests, when it needs a new one
      */
    case Accepted(next: Option[DpopNonce])

    /**
      * There was none, or it is not ours or too old.
      */
    case Refused(freshNonce: DpopNonce)

  }

  def apply(dpopNonceConfig: DpopNonceConfig): DpopNonceService = LiveDpopNonceService(
    dpopNonceConfig
  )

  val layer: URLayer[DpopNonceConfig, DpopNonceService] =
    ZLayer.fromFunction(DpopNonceService(_))

  /**
    * Needs no store: a nonce is the time at which it was made, encrypted with AES-GCM, so every
    * server with the key can check it.
    */
  private final class LiveDpopNonceService(config: DpopNonceConfig) extends DpopNonceService {

    private val keys = config.key :: config.previousKey.toList

    def check(presented: Option[DpopNonce]): UIO[CheckResult] =
      Clock.instant.flatMap(now =>
        ZIO.succeed {
          presented.flatMap(age(_, now)) match {
            case None                                                          => CheckResult.Refused(createAt(config.key, now))
            case Some(nonceAgeMillis) if nonceAgeMillis * 2 < lifetime(config) =>
              CheckResult.Accepted(None)
            case Some(_) => CheckResult.Accepted(Some(createAt(config.key, now)))
          }
        }
      )

    /**
      * How many milliseconds ago it was made. None if it is not ours or not valid now.
      */
    private def age(nonce: DpopNonce, now: Instant): Option[Long] =
      decode(nonce)
        .flatMap(bytes => keys.iterator.flatMap(decrypt(_, bytes)).nextOption())
        .map(now.toEpochMilli - _)
        .filter(nonceAgeMillis =>
          nonceAgeMillis <= lifetime(config) && -nonceAgeMillis <= config.clockSkew.toMillis
        )

  }

  private val random = SecureRandom()

  /**
    * A nonce that was made at this time. Outside of this file only for tests.
    */
  private[resourceserver] def createAt(key: DpopNonceKey, now: Instant): DpopNonce = {
    val iv = new Array[Byte](IvBytes)
    random.nextBytes(iv)
    val cipher = Cipher.getInstance(Transformation)
    cipher.init(Cipher.ENCRYPT_MODE, key.secret, GCMParameterSpec(TagBits, iv))
    cipher.updateAAD(AssociatedData)
    val issuedAtBytes = ByteBuffer.allocate(java.lang.Long.BYTES).putLong(now.toEpochMilli).array
    // base64url fits the rule of the type
    DpopNonce.assume(
      Base64.getUrlEncoder.withoutPadding.encodeToString(iv ++ cipher.doFinal(issuedAtBytes))
    )
  }

  private val Transformation = "AES/GCM/NoPadding"
  private val TagBits        = 128
  private val IvBytes        = 12
  private val NonceBytes     = IvBytes + java.lang.Long.BYTES + TagBits / 8

  /**
    * Part of every encryption, so that nothing else that was made with the same key is a nonce.
    */
  private val AssociatedData = "dpop-nonce-v1".getBytes(US_ASCII)

  private def lifetime(dpopNonceConfig: DpopNonceConfig): Long = dpopNonceConfig.lifetime.toMillis

  private def decode(nonce: DpopNonce): Option[Array[Byte]] =
    if (nonce.length > 100) None
    else
      try Some(Base64.getUrlDecoder.decode(nonce)).filter(_.length == NonceBytes)
      catch { case _: IllegalArgumentException => None }

  /**
    * The time in it. None if it was made with another key or changed.
    */
  private def decrypt(key: DpopNonceKey, bytes: Array[Byte]): Option[Long] =
    try {
      val cipher = Cipher.getInstance(Transformation)
      cipher.init(Cipher.DECRYPT_MODE, key.secret, GCMParameterSpec(TagBits, bytes, 0, IvBytes))
      cipher.updateAAD(AssociatedData)
      Some(ByteBuffer.wrap(cipher.doFinal(bytes, IvBytes, bytes.length - IvBytes)).getLong)
    } catch { case _: GeneralSecurityException => None }

}
