package resourceserver.model

import java.util.Arrays

import zio.json.JsonDecoder

/**
  * Raw JSON payload bytes kept alongside parsed claims so downstream routes can decode custom
  * claims lazily via [[JsonReader]] without extra parsing on the hot path. Never printed.
  */
private[resourceserver] final class RawClaims private (private val bytes: Option[Array[Byte]]) {

  def decode[A: JsonDecoder]: Either[String, A] =
    bytes match {
      case Some(payload) => JsonReader.read[A](payload)
      case None          => Left("No raw claims payload available")
    }

  def size: Int = bytes.fold(0)(_.length)

  def isCacheable: Boolean = size <= 8192

  def isEmpty: Boolean = bytes.isEmpty

  override def equals(other: Any): Boolean = other match {
    case that: RawClaims =>
      (bytes, that.bytes) match {
        case (Some(a), Some(b)) => Arrays.equals(a, b)
        case (None, None)       => true
        case _                  => false
      }
    case _ => false
  }

  override def hashCode(): Int = bytes.fold(0)(Arrays.hashCode)

  override def toString: String = "RawClaims([redacted])"

}

private[resourceserver] object RawClaims {

  given CanEqual[RawClaims, RawClaims] = CanEqual.derived

  val Empty: RawClaims = new RawClaims(None)

  def of(bytes: Array[Byte]): RawClaims = new RawClaims(Some(bytes.clone()))

}
