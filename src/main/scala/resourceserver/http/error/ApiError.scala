package resourceserver.http.error

import zio.http.{Body, Header, MediaType, Response, Status}
import zio.json.*

import resourceserver.model.dpop.DpopChallenge
import resourceserver.model.error.{AuthError, ErrorCode, ErrorDescription, ErrorResponse}

/**
  * Every way in which this API refuses a request.
  */
enum ApiError derives CanEqual {

  case AuthFailed(error: AuthError)

  /**
    * A server capacity limit was reached.
    */
  case Overloaded(reason: ApiError.OverloadReason)
  case TimedOut

  /**
    * The headers together are longer than any token and proof need.
    */
  case HeadersTooLarge

  /**
    * Longer than this route takes.
    */
  case BodyTooLarge
  case RouteNotFound

  // What the routes of an application refuse. The problem is for the developer of the client, and says nothing about data of others

  case BadRequest(problem: String)
  case Forbidden(problem: String)

  /**
    * Something that the request names is not there, or belongs to somebody else: the answer is the
    * same, so that nobody finds out what others have.
    */
  case NotFound(problem: String)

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
    * Which limit caused a 503 Overloaded refusal. Kept out of client responses and used only in
    * metrics.
    */
  enum OverloadReason(val label: String) derives CanEqual {

    case Concurrency       extends OverloadReason("concurrency")
    case ClientConcurrency extends OverloadReason("client_concurrency")
    case UnsentBytes       extends OverloadReason("unsent_bytes")

  }

  extension (apiError: ApiError) {

    /**
      * For a refusal, as in RFC 6750 section 3.1 and RFC 9449 section 7.1.
      */
    def status: Status = apiError match {
      case AuthFailed(AuthError.MissingOrUnsupportedCredentials)   => Status.Unauthorized
      case AuthFailed(AuthError.InvalidRequest)                    => Status.BadRequest
      case AuthFailed(AuthError.InvalidToken(_))                   => Status.Unauthorized
      case AuthFailed(AuthError.InvalidDpopProof(_))               => Status.Unauthorized
      case AuthFailed(AuthError.UseDpopNonce(_))                   => Status.Unauthorized
      case AuthFailed(AuthError.InsufficientScope(_))              => Status.Forbidden
      case AuthFailed(AuthError.InsufficientUserAuthentication(_)) => Status.Unauthorized
      case AuthFailed(AuthError.DependencyUnavailable(_))          => Status.ServiceUnavailable
      case Overloaded(_)                                           => Status.ServiceUnavailable
      case TimedOut                                                => Status.ServiceUnavailable
      case HeadersTooLarge                                         => Status.RequestHeaderFieldsTooLarge
      case BodyTooLarge                                            => Status.RequestEntityTooLarge
      case RouteNotFound                                           => Status.NotFound
      case BadRequest(_)                                           => Status.BadRequest
      case Forbidden(_)                                            => Status.Forbidden
      case NotFound(_)                                             => Status.NotFound
      case Conflict(_)                                             => Status.Conflict
      case Internal                                                => Status.InternalServerError
    }

    /**
      * The answer, with the same JSON for all errors. The text is fixed and does not say which
      * check failed.
      */
    def response: Response = {
      val baseResponse = Response(
        status = apiError.status,
        body = Body.fromString(apiError.document.toJson)
      ).addHeader(Header.ContentType(MediaType.application.json))
        .addHeader(Header.CacheControl.NoStore)
      if (apiError.status.code == 503) baseResponse.addHeader("Retry-After", "1") else baseResponse
    }

    private def document: ErrorResponse = apiError match {
      case AuthFailed(authError)    => authErrorDocument(authError)
      case Overloaded(_) | TimedOut => unavailable
      case HeadersTooLarge          =>
        ErrorResponse(ErrorCode.InvalidRequest, Some(ErrorDescription("The headers are too large")))
      case BodyTooLarge =>
        ErrorResponse(ErrorCode.InvalidRequest, Some(ErrorDescription("The body is too large")))
      case RouteNotFound =>
        ErrorResponse(ErrorCode("not_found"), Some(ErrorDescription("There is nothing here")))
      case BadRequest(problem) => ErrorResponse(ErrorCode.InvalidRequest, describe(problem))
      case Forbidden(problem)  => ErrorResponse(ErrorCode("forbidden"), describe(problem))
      case NotFound(problem)   => ErrorResponse(ErrorCode("not_found"), describe(problem))
      case Conflict(problem)   => ErrorResponse(ErrorCode("conflict"), describe(problem))
      case Internal            =>
        ErrorResponse(ErrorCode("internal_error"), Some(ErrorDescription("The request failed")))
    }

  }

  /**
    * The `WWW-Authenticate` header of a refusal. None when new credentials would not help.
    */
  def challenge(authError: AuthError): Option[DpopChallenge] = authError match {
    // Without credentials there should be no error code (RFC 6750 section 3.1)
    case AuthError.MissingOrUnsupportedCredentials => Some(DpopChallenge())
    case AuthError.InvalidRequest                  => Some(DpopChallenge(error = Some(ErrorCode.InvalidRequest)))
    case AuthError.InvalidToken(_)                 => Some(DpopChallenge(error = Some(ErrorCode.InvalidToken)))
    case AuthError.InvalidDpopProof(_)             =>
      Some(DpopChallenge(error = Some(ErrorCode.InvalidDpopProof)))
    case AuthError.UseDpopNonce(_)                  => Some(DpopChallenge(error = Some(ErrorCode.UseDpopNonce)))
    case AuthError.InsufficientScope(requiredScope) =>
      Some(DpopChallenge(scope = Some(requiredScope), error = Some(ErrorCode.InsufficientScope)))
    case AuthError.InsufficientUserAuthentication(authenticationRequirements) =>
      Some(
        DpopChallenge(
          error = Some(ErrorCode.InsufficientUserAuthentication),
          authentication = Some(authenticationRequirements)
        )
      )
    case AuthError.DependencyUnavailable(_) => None
  }

  private def authErrorDocument(authError: AuthError): ErrorResponse = authError match {
    case AuthError.MissingOrUnsupportedCredentials =>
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
    case AuthError.DependencyUnavailable(_) => unavailable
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
