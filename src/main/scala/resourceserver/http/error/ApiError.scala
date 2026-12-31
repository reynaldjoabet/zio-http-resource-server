package resourceserver.http.error

import zio.http.{Body, Header, MediaType, Response, Status}
import zio.json.*

import resourceserver.model.dpop.DpopChallenge
import resourceserver.model.error.{AuthError, ErrorCode, ErrorDescription, ErrorResponse}

/**
  * Every way in which this API refuses a request.
  */
enum ApiError derives CanEqual {

  case Refused(error: AuthError)

  /**
    * A server capacity limit was reached.
    */
  case Busy(reason: ApiError.BusyReason)
  case TookTooLong

  /**
    * The headers together are longer than any token and proof need.
    */
  case HeadersTooLarge

  /**
    * Longer than this route takes.
    */
  case BodyTooLarge
  case NotFound

  // What the routes of an application refuse. The problem is for the developer of the client, and says nothing about data of others

  case Invalid(problem: String)
  case Forbidden(problem: String)

  /**
    * Something that the request names is not there, or belongs to somebody else: the answer is the
    * same, so that nobody finds out what others have.
    */
  case Missing(problem: String)

  /**
    * The request is right, but not for how things are now.
    */
  case Conflict(problem: String)

  /**
    * A mistake of ours. The cause is only in the logs.
    */
  case Internal

}

object ApiError {

  /**
    * Which limit caused a 503 Busy refusal. Kept out of client responses and used only in metrics.
    */
  enum BusyReason(val label: String) derives CanEqual {

    case Concurrency       extends BusyReason("concurrency")
    case ClientConcurrency extends BusyReason("client_concurrency")
    case UnsentBytes       extends BusyReason("unsent_bytes")

  }

  extension (apiError: ApiError) {

    /**
      * For a refusal, as in RFC 6750 section 3.1 and RFC 9449 section 7.1.
      */
    def status: Status = apiError match {
      case Refused(AuthError.NoCredentials)                     => Status.Unauthorized
      case Refused(AuthError.InvalidRequest)                    => Status.BadRequest
      case Refused(AuthError.InvalidToken(_))                   => Status.Unauthorized
      case Refused(AuthError.InvalidDpopProof(_))               => Status.Unauthorized
      case Refused(AuthError.UseDpopNonce(_))                   => Status.Unauthorized
      case Refused(AuthError.InsufficientScope(_))              => Status.Forbidden
      case Refused(AuthError.InsufficientUserAuthentication(_)) => Status.Unauthorized
      case Refused(AuthError.Unavailable(_))                    => Status.ServiceUnavailable
      case Busy(_)                                              => Status.ServiceUnavailable
      case TookTooLong                                          => Status.ServiceUnavailable
      case HeadersTooLarge                                      => Status.RequestHeaderFieldsTooLarge
      case BodyTooLarge                                         => Status.RequestEntityTooLarge
      case NotFound                                             => Status.NotFound
      case Invalid(_)                                           => Status.BadRequest
      case Forbidden(_)                                         => Status.Forbidden
      case Missing(_)                                           => Status.NotFound
      case Conflict(_)                                          => Status.Conflict
      case Internal                                             => Status.InternalServerError
    }

    /**
      * The answer, with the same JSON for all errors. The text is fixed and does not say which
      * check failed.
      */
    def response: Response = {
      val refusal = Response(
        status = apiError.status,
        body = Body.fromString(apiError.document.toJson)
      ).addHeader(Header.ContentType(MediaType.application.json))
        .addHeader(Header.CacheControl.NoStore)
      if (apiError.status.code == 503) refusal.addHeader("Retry-After", "1") else refusal
    }

    private def document: ErrorResponse = apiError match {
      case Refused(refused)      => refusal(refused)
      case Busy(_) | TookTooLong => unavailable
      case HeadersTooLarge       =>
        ErrorResponse(ErrorCode.InvalidRequest, Some(ErrorDescription("The headers are too large")))
      case BodyTooLarge =>
        ErrorResponse(ErrorCode.InvalidRequest, Some(ErrorDescription("The body is too large")))
      case NotFound =>
        ErrorResponse(ErrorCode("not_found"), Some(ErrorDescription("There is nothing here")))
      case Invalid(problem)   => ErrorResponse(ErrorCode.InvalidRequest, describe(problem))
      case Forbidden(problem) => ErrorResponse(ErrorCode("forbidden"), describe(problem))
      case Missing(problem)   => ErrorResponse(ErrorCode("not_found"), describe(problem))
      case Conflict(problem)  => ErrorResponse(ErrorCode("conflict"), describe(problem))
      case Internal           =>
        ErrorResponse(ErrorCode("internal_error"), Some(ErrorDescription("The request failed")))
    }

  }

  /**
    * The `WWW-Authenticate` header of a refusal. None when new credentials would not help.
    */
  def challenge(authError: AuthError): Option[DpopChallenge] = authError match {
    // Without credentials there should be no error code (RFC 6750 section 3.1)
    case AuthError.NoCredentials       => Some(DpopChallenge())
    case AuthError.InvalidRequest      => Some(DpopChallenge(error = Some(ErrorCode.InvalidRequest)))
    case AuthError.InvalidToken(_)     => Some(DpopChallenge(error = Some(ErrorCode.InvalidToken)))
    case AuthError.InvalidDpopProof(_) =>
      Some(DpopChallenge(error = Some(ErrorCode.InvalidDpopProof)))
    case AuthError.UseDpopNonce(_)                  => Some(DpopChallenge(error = Some(ErrorCode.UseDpopNonce)))
    case AuthError.InsufficientScope(requiredScope) =>
      Some(DpopChallenge(scope = Some(requiredScope), error = Some(ErrorCode.InsufficientScope)))
    case AuthError.InsufficientUserAuthentication(authenticationRequirements) =>
      Some(
        DpopChallenge(
          error = Some(ErrorCode.InsufficientUserAuthentication),
          login = Some(authenticationRequirements)
        )
      )
    case AuthError.Unavailable(_) => None
  }

  private def refusal(authError: AuthError): ErrorResponse = authError match {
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
    case AuthError.InvalidDpopProof(_) =>
      ErrorResponse(
        ErrorCode.InvalidDpopProof,
        Some(ErrorDescription("The DPoP proof does not fit this request"))
      )
    case AuthError.UseDpopNonce(_) =>
      ErrorResponse(
        ErrorCode.UseDpopNonce,
        Some(ErrorDescription("The DPoP proof needs the nonce of this answer"))
      )
    case AuthError.InsufficientScope(_) =>
      ErrorResponse(
        ErrorCode.InsufficientScope,
        Some(ErrorDescription("The access token does not allow this"))
      )
    case AuthError.InsufficientUserAuthentication(_) =>
      ErrorResponse(
        ErrorCode.InsufficientUserAuthentication,
        Some(ErrorDescription("The user has to log in again for this"))
      )
    case AuthError.Unavailable(_) => unavailable
  }

  // Enough for a list of what is wrong in a file, and not for a whole file
  private val MaxDescriptionChars = 2000

  /**
    * The problem can quote the request, so characters that a description may not have are replaced.
    */
  private def describe(problem: String): Option[ErrorDescription] =
    ErrorDescription.option(
      problem
        .take(MaxDescriptionChars)
        .map(char => if (char < ' ' || char > '~' || char == '\\') '?' else char)
        .replace('"', '\'')
    )

  private def unavailable: ErrorResponse =
    ErrorResponse(
      ErrorCode("temporarily_unavailable"),
      Some(ErrorDescription("Try again in a moment"))
    )

}
