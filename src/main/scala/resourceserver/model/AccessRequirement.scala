package resourceserver.model

import resourceserver.model.token.AuthenticationRequirements

/**
  * What a route needs of the token of a request.
  *
  * @param login
  *   None when it does not matter when and how the user logged in
  * @param freshRevocationCheck
  *   when true, bypasses the introspection cache and asks the authorization server directly
  */
final case class AccessRequirement(
    scope: Scope,
    login: Option[AuthenticationRequirements] = None,
    freshRevocationCheck: Boolean = false
) derives CanEqual
