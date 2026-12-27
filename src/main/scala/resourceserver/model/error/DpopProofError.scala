package resourceserver.model.error

/**
  * What is wrong with a DPoP proof: the checks of RFC 9449 section 4.3.
  */
enum DpopProofError derives CanEqual {

  case Missing
  case Several
  case Malformed
  case WrongType
  case AlgorithmNotAllowed

  /**
    * There is no `jwk` in the header, or it is not a public key.
    */
  case NoPublicKey
  case BadSignature

  /**
    * A claim is missing or malformed. The message names it, and does not repeat its value.
    */
  case InvalidClaims(message: String)
  case OtherMethod
  case OtherUri
  case TooOld
  case InTheFuture

  /**
    * There is no `ath`, or it is the hash of another token.
    */
  case OtherToken
  case AlreadyUsed

}
