package resourceserver.model.error

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.CompiledMatch

// What a refusal says to the client: the refined types, and after them their rule.

/**
  * An `error` code (RFC 6749 appendix A.7). The list is open: extensions register their own, and
  * any well-formed code can arrive from another server.
  */
type ErrorCode = ErrorCode.T
object ErrorCode extends RefinedSubtype[String, UnquotedAsciiWithSpaces] {

  given CanEqual[T, T] = CanEqual.derived

  // Protected resources: RFC 6750 section 3.1

  /**
    * A parameter is missing, wrong or sent twice, or the request is malformed in another way.
    * Status 400.
    */
  val InvalidRequest: ErrorCode = ErrorCode("invalid_request")

  /**
    * The access token is expired, revoked, malformed or otherwise not valid. Status 401. The client
    * may get a new one and try again.
    */
  val InvalidToken: ErrorCode = ErrorCode("invalid_token")

  /**
    * The access token is valid, but its scope is not enough. Status 403.
    */
  val InsufficientScope: ErrorCode = ErrorCode("insufficient_scope")

  /**
    * The user has to log in again, or in another way (RFC 9470 section 3). Status 401.
    */
  val InsufficientUserAuthentication: ErrorCode = ErrorCode("insufficient_user_authentication")

  // RFC 9449 sections 7.1 and 9

  /**
    * The DPoP proof is not valid.
    */
  val InvalidDpopProof: ErrorCode = ErrorCode("invalid_dpop_proof")

  /**
    * The proof needs the nonce from the `DPoP-Nonce` header of this answer. The client makes a new
    * proof with it and tries again.
    */
  val UseDpopNonce: ErrorCode = ErrorCode("use_dpop_nonce")

}

/**
  * An `error_description` (RFC 6749 appendix A.8), for the developer of the client and not for its
  * user.
  */
type ErrorDescription = ErrorDescription.T
object ErrorDescription extends RefinedSubtype[String, UnquotedAsciiWithSpaces] {
  given CanEqual[T, T] = CanEqual.derived
}

// --- Rules ---

/**
  * `1*NQSCHAR` of RFC 6749 appendix A.
  */
type UnquotedAsciiWithSpaces =
  DescribedAs[
    CompiledMatch["[\\x20\\x21\\x23-\\x5B\\x5D-\\x7E]+"],
    "Should be printable ASCII without quotes or backslashes, and not empty"
  ]
