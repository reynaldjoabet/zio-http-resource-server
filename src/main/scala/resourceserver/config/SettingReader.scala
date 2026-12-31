package resourceserver.config

import java.util.concurrent.TimeUnit.SECONDS

import scala.concurrent.duration.FiniteDuration

import zio.{Chunk, Config}

import resourceserver.model.NonNegativeDuration

/**
  * Reads one environment variable. The value is always checked, and the message says what is wrong
  * without repeating the value. A default is only for a variable that is not there: a mistyped one
  * stops the server.
  */
object SettingReader {

  def text[A](name: String)(parse: String => Either[String, A]): Config[A] =
    Config.string.mapOrFail(value => invalid(parse(value))).nested(name)

  /**
    * For a value that must not be printed.
    */
  def secret[A](name: String)(parse: String => Either[String, A]): Config[A] =
    Config.secret.mapOrFail(value => invalid(parse(value.stringValue))).nested(name)

  def number[A](name: String)(parse: Int => Either[String, A]): Config[A] =
    text(name)(value => value.toIntOption.toRight("Should be a whole number").flatMap(parse))

  def seconds(name: String, max: Int): Config[NonNegativeDuration] =
    number(name)(value =>
      if (value > max) Left(s"Should be at most $max")
      else NonNegativeDuration.either(FiniteDuration(value.toLong, SECONDS))
    )

  /**
    * One of a few words.
    */
  def oneOf[A](name: String)(first: (String, A), others: (String, A)*): Config[A] = {
    val values = first :: others.toList
    text(name)(value =>
      values
        .collectFirst { case (`value`, parsedValue) => parsedValue }
        .toRight(s"Should be one of: ${values.map((word, _) => word).mkString(", ")}")
    )
  }

  /**
    * For a rule that is about more than the value of this variable.
    */
  def invalidSetting(name: String, message: String): Config.Error =
    Config.Error.InvalidData(Chunk(name), message)

  /**
    * Every problem as the name of the variable and what is wrong with it.
    */
  def describeErrors(error: Config.Error): List[(String, String)] = error match {
    case Config.Error.And(left, right)              => describeErrors(left) ++ describeErrors(right)
    case Config.Error.Or(left, right)               => describeErrors(left) ++ describeErrors(right)
    case Config.Error.InvalidData(path, message)    => List(path.mkString("_") -> message)
    case Config.Error.MissingData(path, _)          => List(path.mkString("_") -> "Is not set")
    case Config.Error.SourceUnavailable(path, _, _) => List(path.mkString("_") -> "Cannot be read")
    case Config.Error.Unsupported(path, _)          => List(path.mkString("_") -> "Cannot be read")
  }

  private def invalid[A](result: Either[String, A]): Either[Config.Error, A] =
    result.left.map(message => Config.Error.InvalidData(message = message))

}
