package resourceserver.model

import java.nio.charset.StandardCharsets.UTF_8

import com.github.plokhotnyuk.jsoniter_scala.core.*

/**
  * Reads and writes the JSON documents: `JsonDocument.read[IntrospectionResponse](body)`.
  */
object JsonDocument {

  // By default the message contains a part of the body, which may hold a token.
  private val readerConfig = ReaderConfig.withAppendHexDumpToParseException(false)

  /**
    * The document, or what is wrong with it. The message does not quote the body.
    */
  def read[A: JsonValueCodec](json: Array[Byte]): Either[String, A] =
    try Right(readFromArray[A](json, readerConfig))
    catch { case e: JsonReaderException => Left(e.getMessage) }

  def read[A: JsonValueCodec](json: String): Either[String, A] = read[A](json.getBytes(UTF_8))

  def write[A: JsonValueCodec](document: A): String = writeToString(document)

}
