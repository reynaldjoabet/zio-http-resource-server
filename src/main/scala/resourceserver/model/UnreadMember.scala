package resourceserver.model

import zio.json.{JsonCodec, JsonDecoder, JsonEncoder}
import zio.json.internal.{Lexer, RetractReader}
import zio.json.JsonDecoder.JsonError

/**
  * A member of a JSON document that is there. What it says is skipped, however deep it is, so this
  * is for something that is refused because we cannot act on it.
  */
sealed abstract class UnreadMember derives CanEqual

object UnreadMember extends UnreadMember {

  given JsonCodec[UnreadMember] = JsonCodec(
    // Its value is not known any more
    JsonEncoder.map[String, String].contramap[UnreadMember](_ => Map.empty),
    new JsonDecoder[UnreadMember] {
      def unsafeDecode(trace: List[JsonError], in: RetractReader): UnreadMember = {
        Lexer.skipValue(trace, in)
        UnreadMember
      }
    }
  )

}
