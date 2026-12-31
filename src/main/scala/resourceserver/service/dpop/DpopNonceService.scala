package resourceserver.service.dpop

import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64

import zio.{Clock, UIO, URLayer, ZIO, ZLayer}

import resourceserver.config.dpop.DpopNonceConfig
import resourceserver.model.dpop.{DpopNonce, DpopNonceKey}
import javax.crypto.Mac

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
    * Needs no store: a nonce is the time at which it was made, authenticated with HMAC-SHA256, so
    * every server with the key can check it without an IV collision limit or randomness contention.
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
        .flatMap(bytes => keys.iterator.flatMap(verify(_, bytes)).nextOption())
        .map(now.toEpochMilli - _)
        .filter(nonceAgeMillis =>
          nonceAgeMillis <= lifetime(config) && -nonceAgeMillis <= config.clockSkew.toMillis
        )

  }

  private val Algorithm  = "HmacSHA256"
  private val TimeBytes  = java.lang.Long.BYTES
  private val TagBytes   = 32
  private val NonceBytes = TimeBytes + TagBytes

  /**
    * Part of every MAC, so that nothing else that was made with the same key is a nonce.
    */
  private val DomainSeparator = "dpop-nonce-v2".getBytes(US_ASCII)

  private val threadLocalMac: ThreadLocal[Mac] =
    ThreadLocal.withInitial(() => Mac.getInstance(Algorithm))

  /**
    * A nonce that was made at this time. Outside of this file only for tests.
    */
  private[resourceserver] def createAt(key: DpopNonceKey, now: Instant): DpopNonce = {
    val issuedAtBytes = ByteBuffer.allocate(TimeBytes).putLong(now.toEpochMilli).array
    val tag           = computeTag(key, issuedAtBytes)
    val combined      = new Array[Byte](NonceBytes)
    System.arraycopy(issuedAtBytes, 0, combined, 0, TimeBytes)
    System.arraycopy(tag, 0, combined, TimeBytes, TagBytes)
    // base64url fits the rule of the type
    DpopNonce.assume(Base64.getUrlEncoder.withoutPadding.encodeToString(combined))
  }

  private def lifetime(dpopNonceConfig: DpopNonceConfig): Long = dpopNonceConfig.lifetime.toMillis

  private def decode(nonce: DpopNonce): Option[Array[Byte]] =
    if (nonce.length > 100) None
    else
      try Some(Base64.getUrlDecoder.decode(nonce)).filter(_.length == NonceBytes)
      catch { case _: IllegalArgumentException => None }

  /**
    * The time in it. None if it was made with another key or changed.
    */
  private def verify(key: DpopNonceKey, bytes: Array[Byte]): Option[Long] = {
    val expected = computeTag(key, bytes, 0, TimeBytes)
    val actual   = java.util.Arrays.copyOfRange(bytes, TimeBytes, NonceBytes)
    if (MessageDigest.isEqual(expected, actual))
      Some(ByteBuffer.wrap(bytes, 0, TimeBytes).getLong)
    else None
  }

  private def computeTag(
      key: DpopNonceKey,
      timeBytes: Array[Byte],
      offset: Int = 0,
      length: Int = TimeBytes
  ): Array[Byte] = {
    val mac = threadLocalMac.get
    mac.init(key.secret)
    mac.update(DomainSeparator)
    mac.update(timeBytes, offset, length)
    mac.doFinal
  }

}
