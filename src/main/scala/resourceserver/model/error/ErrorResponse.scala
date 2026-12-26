package resourceserver.model.error

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import resourceserver.model.JsonCodecs

/**
  * The body of a refusal, in the form that the OAuth endpoints use (RFC 6749 section 5.2). Using it
  * for an API is our own choice: what the RFCs ask of an API is the
  * [[resourceserver.model.dpop.DpopChallenge]].
  */
final case class ErrorResponse(
    error: ErrorCode,
    errorDescription: Option[ErrorDescription] = None
) derives CanEqual

object ErrorResponse {
  given JsonValueCodec[ErrorResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
