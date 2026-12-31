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
    if (isPureAscii(bytes)) Right(new String(bytes, StandardCharsets.US_ASCII))
    else
      try Right(StandardCharsets.UTF_8.newDecoder.decode(ByteBuffer.wrap(bytes)).toString)
      catch { case _: CharacterCodingException => Left("Should be UTF-8") }

  private def isPureAscii(bytes: Array[Byte]): Boolean = {
    var i = 0
    while (i < bytes.length) {
      if ((bytes(i) & 0x80) != 0) return false
      i += 1
    }
    true
  }

  /**
    * The document is an object, a list or a text. A number alone is refused.
    */
  def read[A](json: String)(using decoder: JsonDecoder[A]): Either[String, A] =
    if (hasExtremeExponent(json))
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
    if (isTooDeep(json)) Left("Should not be nested so deeply")
    else read[Json](json)

  // The deepest document that anybody has to send has about 6 levels
  private val MaxDepth = 32

  /**
    * Whether lists and objects are inside each other more than [[MaxDepth]] times, skipping string
    * literals without allocating. What reads or checks a tree calls itself for each level. Some
    * thousand levels, in a few KB, are more than the stack holds, and ZIO ends the whole server on
    * a `StackOverflowError`. So this has to come first, and must not call itself.
    */
  private def isTooDeep(json: String): Boolean = {
    val len          = json.length
    var insideString = false
    var depth        = 0
    var i            = 0
    while (i < len) {
      json.charAt(i) match {
        case '"'                        => insideString = !insideString
        case '\\' if insideString       => i += 1
        case '[' | '{' if !insideString =>
          depth += 1
          if (depth > MaxDepth) return true
        case ']' | '}' if !insideString => depth -= 1
        case _                          => ()
      }
      i += 1
    }
    false
  }

  /**
    * Detects `[0-9.][eE][+-]?0*[1-9][0-9]{2}` outside JSON string literals in a single
    * allocation-free pass. `1e1000000000` is short, but rounding it makes a number with a billion
    * digits, which keeps a CPU busy for minutes, and a time limit cannot stop that.
    */
  private def hasExtremeExponent(json: String): Boolean = {
    val len          = json.length
    var insideString = false
    var prevNumChar  = false
    var i            = 0
    while (i < len) {
      val c = json.charAt(i)
      if (insideString) {
        if (c == '"') insideString = false
        else if (c == '\\') i += 1
        prevNumChar = false
      } else {
        if (c == '"') {
          insideString = true
          prevNumChar = false
        } else if ((c == 'e' || c == 'E') && prevNumChar) {
          var j = i + 1
          if (j < len && (json.charAt(j) == '+' || json.charAt(j) == '-')) j += 1
          while (j < len && json.charAt(j) == '0') j                         += 1
          if (j + 2 < len) {
            val d1 = json.charAt(j)
            val d2 = json.charAt(j + 1)
            val d3 = json.charAt(j + 2)
            if (d1 >= '1' && d1 <= '9' && d2 >= '0' && d2 <= '9' && d3 >= '0' && d3 <= '9')
              return true
          }
          prevNumChar = false
        } else {
          prevNumChar = (c >= '0' && c <= '9') || c == '.'
        }
      }
      i += 1
    }
    false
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
