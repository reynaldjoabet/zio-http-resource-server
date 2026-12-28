package resourceserver.infra

import zio.ZIOAspect

/**
  * The details of a log line as key/value annotations, so that the message stays a constant
  * sentence and lines can be searched and grouped. Never give it tokens, keys, passwords or bodies.
  */
object LogContext {

  def details(pairs: (String, Any)*): ZIOAspect[Nothing, Any, Nothing, Any, Nothing, Any] =
    ZIOAspect.annotated(pairs.map((key, value) => key -> value.toString)*)

}
