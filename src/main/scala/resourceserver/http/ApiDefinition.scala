package resourceserver.http

import resourceserver.http.middleware.AuthMiddleware
import resourceserver.model.ScopeToken

/**
  * What an application adds to the server.
  *
  * @param scopes
  *   every scope that the routes need, for the metadata that clients read
  * @param routes
  *   the routes, protected with the given middleware
  */
final case class ApiDefinition(scopes: List[ScopeToken], routes: AuthMiddleware => ApiRoutes)
