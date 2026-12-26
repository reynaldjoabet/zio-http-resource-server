package resourceserver.http.error

import zio.http.{Body, Header, MediaType, Response, Status}

import resourceserver.model.dpop.DpopChallenge
import resourceserver.model.error.{AuthError, ErrorCode, ErrorDescription, ErrorResponse}
import resourceserver.model.JsonDocument

/**
  * Every way in which this API refuses a request.
  */
enum ApiError derives CanEqual {

  case Refused(error: AuthError)

  /**
    * As many requests as allowed are being worked on.
    */
  case Busy
  case TookTooLong

  /**
    * The headers together are longer than any token and proof need.
    */
  case HeadersTooLarge
  case NotFound

  /**
    * A mistake of ours. The cause is only in the logs.
    */
  case Internal

}

object ApiError {

  extension (error: ApiError) {

    /**
      * For a refusal, as in RFC 6750 section 3.1 and RFC 9449 section 7.1.
      */
    def status: Status = error match {
      case Refused(AuthError.NoCredentials)        => Status.Unauthorized
      case Refused(AuthError.InvalidRequest)       => Status.BadRequest
      case Refused(AuthError.InvalidToken(_))      => Status.Unauthorized
      case Refused(AuthError.InvalidProof(_))      => Status.Unauthorized
      case Refused(AuthError.NonceNeeded(_))       => Status.Unauthorized
      case Refused(AuthError.InsufficientScope(_)) => Status.Forbidden
      case Refused(AuthError.Unavailable(_))       => Status.ServiceUnavailable
      case Busy                                    => Status.ServiceUnavailable
      case TookTooLong                             => Status.ServiceUnavailable
      case HeadersTooLarge                         => Status.RequestHeaderFieldsTooLarge
      case NotFound                                => Status.NotFound
      case Internal                                => Status.InternalServerError
    }

    /**
      * The answer, with the same JSON for all errors. The text is fixed and does not say which
      * check failed.
      */
    def response: Response = {
      val refusal = Response(
        status = error.status,
        body = Body.fromString(JsonDocument.write(error.document))
      ).addHeader(Header.ContentType(MediaType.application.json))
        .addHeader(Header.CacheControl.NoStore)
      if (error.status.code == 503) refusal.addHeader("Retry-After", "1") else refusal
    }

    private def document: ErrorResponse = error match {
      case Refused(refused)   => refusal(refused)
      case Busy | TookTooLong => unavailable
      case HeadersTooLarge    =>
        ErrorResponse(ErrorCode.InvalidRequest, Some(ErrorDescription("The headers are too large")))
      case NotFound =>
        ErrorResponse(ErrorCode("not_found"), Some(ErrorDescription("There is nothing here")))
      case Internal =>
        ErrorResponse(ErrorCode("internal_error"), Some(ErrorDescription("The request failed")))
    }

  }

  /**
    * The `WWW-Authenticate` header of a refusal. None when new credentials would not help.
    */
  def challenge(error: AuthError): Option[DpopChallenge] = error match {
    // Without credentials there should be no error code (RFC 6750 section 3.1)
    case AuthError.NoCredentials               => Some(DpopChallenge())
    case AuthError.InvalidRequest              => Some(DpopChallenge(error = Some(ErrorCode.InvalidRequest)))
    case AuthError.InvalidToken(_)             => Some(DpopChallenge(error = Some(ErrorCode.InvalidToken)))
    case AuthError.InvalidProof(_)             => Some(DpopChallenge(error = Some(ErrorCode.InvalidDpopProof)))
    case AuthError.NonceNeeded(_)              => Some(DpopChallenge(error = Some(ErrorCode.UseDpopNonce)))
    case AuthError.InsufficientScope(required) =>
      Some(DpopChallenge(scope = Some(required), error = Some(ErrorCode.InsufficientScope)))
    case AuthError.Unavailable(_) => None
  }

  private def refusal(error: AuthError): ErrorResponse = error match {
    case AuthError.NoCredentials =>
      ErrorResponse(ErrorCode("unauthorized"), Some(ErrorDescription("An access token is needed")))
    case AuthError.InvalidRequest =>
      ErrorResponse(
        ErrorCode.InvalidRequest,
        Some(ErrorDescription("The Authorization header is malformed or there twice"))
      )
    case AuthError.InvalidToken(_) =>
      ErrorResponse(
        ErrorCode.InvalidToken,
        Some(ErrorDescription("The access token cannot be used here"))
      )
    case AuthError.InvalidProof(_) =>
      ErrorResponse(
        ErrorCode.InvalidDpopProof,
        Some(ErrorDescription("The DPoP proof does not fit this request"))
      )
    case AuthError.NonceNeeded(_) =>
      ErrorResponse(
        ErrorCode.UseDpopNonce,
        Some(ErrorDescription("The DPoP proof needs the nonce of this answer"))
      )
    case AuthError.InsufficientScope(_) =>
      ErrorResponse(
        ErrorCode.InsufficientScope,
        Some(ErrorDescription("The access token does not allow this"))
      )
    case AuthError.Unavailable(_) => unavailable
  }

  private def unavailable: ErrorResponse =
    ErrorResponse(
      ErrorCode("temporarily_unavailable"),
      Some(ErrorDescription("Try again in a moment"))
    )

}
