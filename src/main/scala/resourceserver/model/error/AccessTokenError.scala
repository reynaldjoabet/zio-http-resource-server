package resourceserver.model.error

/**
  * What is wrong with an access token.
  */
enum AccessTokenError derives CanEqual {

  /**
    * It was sent as `Bearer`. A token that is bound to a key must not be accepted that way (RFC
    * 9449 section 7.2).
    */
  case BearerSchemeNotAllowed

  /**
    * Not a signed JWT that can be read.
    */
  case Malformed

  /**
    * The `typ` is not `at+jwt`. It could be another JWT of the same issuer, such as an ID token.
    */
  case WrongType
  case AlgorithmNotAllowed

  /**
    * The issuer has no key that this token could be signed with.
    */
  case UnknownKey
  case BadSignature

  /**
    * A claim is missing or malformed. The message names it, and does not repeat its value.
    */
  case InvalidClaims(message: String)
  case WrongIssuer
  case WrongAudience
  case Expired
  case NotYetValid

  /**
    * The authorization server says that the token is inactive.
    */
  case Inactive
  case IntrospectionClaimMismatch

  /**
    * It has a claim that allows less than its scope, or names somebody who acts for the user, and
    * this API cannot act on it. RFC 9396 and RFC 8693 do not ask for this: it is our own rule.
    */
  case UnsupportedClaim(name: String)

  /**
    * No DPoP key, or a client certificate as well, which this API cannot check.
    */
  case UnsupportedSenderConstraint

  /**
    * The proof is signed with another key than the one the token is bound to.
    */
  case KeyBindingMismatch

}
