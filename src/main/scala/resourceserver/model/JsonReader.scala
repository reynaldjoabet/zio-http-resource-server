package resourceserver.model

import java.nio.charset.{CharacterCodingException, StandardCharsets}
import java.nio.ByteBuffer

import scala.annotation.tailrec

import zio.json.internal.{Lexer, RetractReader}
import zio.json.JsonDecoder
import zio.json.JsonDecoder.JsonError

/**
  * Reads the JSON that others send: `JsonReader.read[IntrospectionResponse](body)`. Use it instead
  * of `fromJson`, which skips whatever comes after the document and replaces bytes that are not
  * UTF-8. To write a document, use `toJson`.
  */
object JsonReader {

  /**
    * The document, or what is wrong with it. The message does not quote the body, which may hold a
    * token: at most one character that was not expected.
    */
  def read[A: JsonDecoder](json: Array[Byte]): Either[String, A] =
    try read[A](StandardCharsets.UTF_8.newDecoder.decode(ByteBuffer.wrap(json)).toString)
    catch { case _: CharacterCodingException => Left("Should be UTF-8") }

  /**
    * The document is an object, a list or a text. A number alone is refused.
    */
  def read[A](json: String)(using decoder: JsonDecoder[A]): Either[String, A] =
    nothingAfter(decoder).decodeJson(json)

  private def nothingAfter[A](decoder: JsonDecoder[A]): JsonDecoder[A] = new JsonDecoder[A] {
    def unsafeDecode(trace: List[JsonError], in: RetractReader): A = {
      val document = decoder.unsafeDecode(trace, in)
      if (isAtEnd(in)) document else Lexer.error("Should end after the document", trace)
    }
  }

  /**
    * Only the white space of RFC 8259 section 2 may be left.
    */
  @tailrec
  private def isAtEnd(in: RetractReader): Boolean = in.read() match {
    case -1                       => true
    case ' ' | '\t' | '\n' | '\r' => isAtEnd(in)
    case _                        => false
  }

}
