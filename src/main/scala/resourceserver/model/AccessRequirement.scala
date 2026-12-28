package resourceserver.model

import resourceserver.model.token.LoginRequirement

/**
  * What a route needs of the token of a request.
  *
  * @param login
  *   None when it does not matter when and how the user logged in
  */
final case class AccessRequirement(scope: Scope, login: Option[LoginRequirement] = None)
    derives CanEqual
