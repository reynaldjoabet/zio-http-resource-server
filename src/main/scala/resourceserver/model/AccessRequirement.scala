package resourceserver.model

import resourceserver.model.token.AuthenticationRequirements

/**
  * What a route needs of the token of a request.
  *
  * @param authentication
  *   None when it does not matter when and how the user logged in
  * @param requireFreshIntrospection
  *   when true, bypasses the introspection cache and asks the authorization server directly
  */
final case class AccessRequirement(
    scope: OAuthScope,
    authentication: Option[AuthenticationRequirements] = None,
    requireFreshIntrospection: Boolean = false
) derives CanEqual
