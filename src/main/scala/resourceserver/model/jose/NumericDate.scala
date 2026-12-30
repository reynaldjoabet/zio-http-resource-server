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
opaque type NumericDate <: Instant = Instant

object NumericDate {

  inline def apply(time: Instant): NumericDate = time

  private val LastSecond = 253402300799d

  given JsonCodec[NumericDate] = JsonCodec(
    JsonEncoder.long.contramap[NumericDate](_.getEpochSecond),
    new JsonDecoder[NumericDate] {
      def unsafeDecode(trace: List[JsonError], in: RetractReader): NumericDate = {
        // JsonDecoder.double would also read a number in quotes
        val seconds = Lexer.double(trace, in)
        // It reads NaN as well, for which every comparison is false
        if (seconds.abs <= LastSecond) {
          val wholeSeconds = seconds.floor
          Instant.ofEpochSecond(wholeSeconds.toLong, ((seconds - wholeSeconds) * 1e9).toLong)
        } else Lexer.error("Should be a time before the year 10000", trace)
      }
    }
  )

}
