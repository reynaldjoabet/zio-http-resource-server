package resourceserver.model.jose

import zio.json.*
import zio.json.internal.{Lexer, RetractReader, Write}
import zio.json.JsonDecoder.JsonError

import io.github.iltotore.iron.zioJson.given

/**
  * An `aud` (RFC 7519 section 4.1.3): the recipients a token is meant for, at least one. In JSON it
  * is an array, or a single text when there is one.
  */
final case class Audience private (members: Set[AudienceMember]) derives CanEqual {
  def contains(member: AudienceMember): Boolean = members.contains(member)
}

object Audience {

  def apply(firstAudienceMember: AudienceMember, otherAudienceMembers: AudienceMember*): Audience =
    new Audience(
      otherAudienceMembers.toSet + firstAudienceMember
    )

  given JsonCodec[Audience] = JsonCodec(
    new JsonEncoder[Audience] {
      def unsafeEncode(audience: Audience, indent: Option[Int], out: Write): Unit =
        audience.members.toList.sorted[String] match {
          case only :: Nil => JsonEncoder.string.unsafeEncode(only, indent, out)
          case all         => JsonEncoder.list[String].unsafeEncode(all, indent, out)
        }
    },
    new JsonDecoder[Audience] {
      def unsafeDecode(trace: List[JsonError], in: RetractReader): Audience = {
        val isText = in.nextNonWhitespace() == '"'
        in.retract()
        val members =
          if (isText) List(JsonDecoder[AudienceMember].unsafeDecode(trace, in))
          else JsonDecoder[List[AudienceMember]].unsafeDecode(trace, in)
        members match {
          case Nil             => Lexer.error("Should name at least one audience", trace)
          case first :: others => Audience(first, others*)
        }
      }
    }
  )

}
