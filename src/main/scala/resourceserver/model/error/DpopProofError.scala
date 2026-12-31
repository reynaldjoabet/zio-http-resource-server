package resourceserver.model.error

/**
  * What is wrong with a DPoP proof: the checks of RFC 9449 section 4.3.
  */
enum DpopProofError derives CanEqual {

  case Missing
  case MultipleProofs
  case Malformed
  case WrongType
  case AlgorithmNotAllowed

  /**
    * There is no `jwk` in the header, or it is not a public key.
    */
  case InvalidOrMissingJwk
  case BadSignature

  /**
    * A claim is missing or malformed. The message names it, and does not repeat its value.
    */
  case InvalidClaims(message: String)
  case OtherMethod
  case OtherUri
  case Expired
  case NotYetValid

  /**
    * There is no `ath`, or it is the hash of another token.
    */
  case InvalidOrMissingAccessTokenHash
  case Replayed

}
