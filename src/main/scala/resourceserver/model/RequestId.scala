package resourceserver.model

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/**
  * Names one request, in the logs and in the `X-Request-Id` header. The characters and the length
  * are our own rule: it is written to the logs, and a client may have chosen it.
  */
type RequestId = RequestId.T
object RequestId
    extends RefinedSubtype[String, DescribedAs[
      CompiledMatch["[A-Za-z0-9._-]{1,64}"],
      "Should be 1 to 64 letters, digits, '.', '_' or '-'"
    ]]
