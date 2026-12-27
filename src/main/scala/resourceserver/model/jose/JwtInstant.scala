package resourceserver.model.jose

import java.time.Instant

import zio.json.{JsonCodec, JsonDecoder, JsonEncoder}
import zio.json.internal.{Lexer, RetractReader}
import zio.json.JsonDecoder.JsonError

/**
  * A time in a JWT, the `NumericDate` of RFC 7519 section 2: in JSON, the seconds since 1970. It
  * may have a fraction when read; whole seconds are written.
  *
  * A type of its own, because zio-json reads and writes an `Instant` as text.
  */
opaque type JwtInstant <: Instant = Instant

object JwtInstant {

  inline def apply(time: Instant): JwtInstant = time

  private val LastSecond = 253402300799d

  given JsonCodec[JwtInstant] = JsonCodec(
    JsonEncoder.long.contramap[JwtInstant](_.getEpochSecond),
    new JsonDecoder[JwtInstant] {
      def unsafeDecode(trace: List[JsonError], in: RetractReader): JwtInstant = {
        // JsonDecoder.double would also read a number in quotes
        val seconds = Lexer.double(trace, in)
        // It reads NaN as well, for which every comparison is false
        if (seconds.abs <= LastSecond) {
          val whole = seconds.floor
          Instant.ofEpochSecond(whole.toLong, ((seconds - whole) * 1e9).toLong)
        } else Lexer.error("Should be a time before the year 10000", trace)
      }
    }
  )

}
