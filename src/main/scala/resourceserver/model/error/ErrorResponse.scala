package resourceserver.model.error

import zio.json.{jsonMemberNames, JsonCodec, SnakeCase}

import io.github.iltotore.iron.zioJson.given

/**
  * The body of a refusal, in the form that the OAuth endpoints use (RFC 6749 section 5.2). Using it
  * for an API is our own choice: what the RFCs ask of an API is the
  * [[resourceserver.model.dpop.DpopChallenge]].
  */
@jsonMemberNames(SnakeCase)
final case class ErrorResponse(
    error: ErrorCode,
    errorDescription: Option[ErrorDescription] = None
) derives CanEqual,
      JsonCodec
