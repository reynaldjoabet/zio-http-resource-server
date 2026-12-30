package resourceserver.model

import java.nio.charset.{CharacterCodingException, StandardCharsets}
import java.nio.ByteBuffer

import scala.annotation.tailrec

import zio.json.ast.Json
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
    utf8(json).flatMap(read[A](_))

  private def utf8(bytes: Array[Byte]): Either[String, String] =
    try Right(StandardCharsets.UTF_8.newDecoder.decode(ByteBuffer.wrap(bytes)).toString)
    catch { case _: CharacterCodingException => Left("Should be UTF-8") }

  /**
    * The document is an object, a list or a text. A number alone is refused.
    */
  def read[A](json: String)(using decoder: JsonDecoder[A]): Either[String, A] =
    if (HugeNumber.findFirstIn(withoutStrings(json)).isDefined)
      Left("A number is too large or too small")
    else refuseTrailingText(decoder).decodeJson(json)

  /**
    * The document as a tree of values, at most [[MaxDepth]] levels deep. Never use `read[Json]` for
    * what a caller sends: it has no such limit. Reading a class needs none, because members that
    * the class does not know are skipped without a call for each level.
    */
  def readTree(json: Array[Byte]): Either[String, Json] =
    utf8(json).flatMap(readTree(_))

  def readTree(json: String): Either[String, Json] =
    if (isTooDeep(withoutStrings(json))) Left("Should not be nested so deeply")
    else read[Json](json)

  // The deepest document that anybody has to send has about 6 levels
  private val MaxDepth = 32

  /**
    * Whether lists and objects are inside each other more than [[MaxDepth]] times. What reads or
    * checks a tree calls itself for each level. Some thousand levels, in a few KB, are more than
    * the stack holds, and ZIO ends the whole server on a `StackOverflowError`. So this has to come
    * first, and must not call itself.
    */
  private def isTooDeep(json: String): Boolean = {
    var depth            = 0
    var maxObservedDepth = 0
    json.foreach {
      case '[' | '{' => depth += 1; maxObservedDepth = maxObservedDepth.max(depth)
      case ']' | '}' => depth -= 1
      case _         => ()
    }
    maxObservedDepth > MaxDepth
  }

  /**
    * An exponent of three digits or more, zeros in front not counted. `1e1000000000` is short, but
    * rounding it makes a number with a billion digits, which keeps a CPU busy for minutes, and a
    * time limit cannot stop that.
    */
  private val HugeNumber = "[0-9.][eE][+-]?0*[1-9][0-9]{2}".r

  /**
    * Without the texts, where such a number means nothing.
    */
  private def withoutStrings(json: String): String = {
    val outsideStrings = StringBuilder(json.length)
    var insideString   = false
    var index          = 0
    while (index < json.length) {
      json.charAt(index) match {
        case '"'                  => insideString = !insideString
        case '\\' if insideString => index += 1
        case char                 => if (!insideString) { val _ = outsideStrings.append(char) }
      }
      index += 1
    }
    outsideStrings.toString
  }

  private def refuseTrailingText[A](decoder: JsonDecoder[A]): JsonDecoder[A] = new JsonDecoder[A] {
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
