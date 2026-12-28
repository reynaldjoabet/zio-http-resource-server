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
  * @param largeBodies
  *   the requests that may have a body of more than 64 KB. None when no route needs it
  */
final case class ApiDefinition(
    scopes: List[ScopeToken],
    routes: AuthMiddleware => ApiRoutes,
    largeBodies: Option[LargeBodies] = None
)
