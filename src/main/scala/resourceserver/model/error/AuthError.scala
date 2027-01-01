package resourceserver.model.error

import resourceserver.model.dpop.DpopNonce
import resourceserver.model.token.AuthenticationRequirements
import resourceserver.model.OAuthScope

/**
  * Why a request is refused. The error inside is for the logs: the caller is only told which kind
  * of thing was wrong. What it is told is in `http/error/ApiError`.
  */
enum AuthError derives CanEqual {

  /**
    * The request has no access token, or credentials of a scheme that this API does not know.
    */
  case MissingOrUnsupportedCredentials

  /**
    * Several `Authorization` headers, or one that is malformed.
    */
  case InvalidRequest

  case InvalidToken(error: AccessTokenError)

  case InvalidDpopProof(error: DpopProofError)

  /**
    * The proof is right, but has no nonce of ours, or one that is too old. The client makes another
    * proof with the fresh one, which goes in the `DPoP-Nonce` header (RFC 9449 section 9).
    */
  case UseDpopNonce(freshNonce: DpopNonce)

  /**
    * The token is valid, but does not have all of this scope.
    */
  case InsufficientScope(required: OAuthScope)

  /**
    * The token is valid, but the user logged in too long ago, or not in one of these ways (RFC
    * 9470).
    */
  case InsufficientUserAuthentication(required: AuthenticationRequirements)

  /**
    * The authorization server or the used proofs cannot be asked, so nothing can be decided. The
    * request is refused, but the client did nothing wrong.
    */
  case DependencyUnavailable(dependency: AuthDependency)

}
