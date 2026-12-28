package resourceserver.model

import resourceserver.model.token.AuthenticationRequirements

/**
  * What a route needs of the token of a request.
  *
  * @param login
  *   None when it does not matter when and how the user logged in
  */
final case class AccessRequirement(scope: Scope, login: Option[AuthenticationRequirements] = None)
    derives CanEqual
