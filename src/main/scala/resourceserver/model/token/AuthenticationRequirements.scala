package resourceserver.model.token

import resourceserver.model.NonNegativeDuration

/**
  * How the user must have logged in for a request that could do much harm (RFC 9470). A token of a
  * program without a user never meets it, because it has no time of a login.
  *
  * @param maxAge
  *   how long ago the login may be. Getting a new token with a refresh token is no login
  * @param acrValues
  *   the accepted ways to log in, the preferred one first. Empty when every way will do. What the
  *   names mean is up to the authorization server
  */
final case class AuthenticationRequirements(maxAge: NonNegativeDuration, acrValues: List[Acr] = Nil)
    derives CanEqual
