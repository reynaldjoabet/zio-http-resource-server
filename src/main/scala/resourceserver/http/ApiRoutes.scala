package resourceserver.http

import zio.http.{Response, Routes}

import resourceserver.model.ScopeToken

/**
  * Routes that someone decided about: they need an access token, or they are open to everybody on
  * purpose. The server only takes these, so a route whose protection was forgotten does not
  * compile.
  *
  * Protected ones come from [[resourceserver.http.middleware.AuthMiddleware.protect]] and carry
  * every [[ScopeToken]] they require so protected resource metadata stays in sync automatically.
  *
  * @param routes
  *   with their protection. For the server, and for tests that go through every route
  * @param scopes
  *   all scopes declared by protected routes in this collection
  */
final class ApiRoutes private (val routes: Routes[Any, Response], val scopes: Set[ScopeToken]) {

  def ++(otherApiRoutes: ApiRoutes): ApiRoutes =
    ApiRoutes(routes ++ otherApiRoutes.routes, scopes ++ otherApiRoutes.scopes)

  /**
    * For what holds for every route, such as a time limit. It must not add routes of a feature.
    */
  private[http] def transform(change: Routes[Any, Response] => Routes[Any, Response]): ApiRoutes =
    ApiRoutes(change(routes), scopes)

}

object ApiRoutes {

  val empty: ApiRoutes = ApiRoutes(Routes.empty, Set.empty)

  /**
    * Anybody can use these, without a token. Say at the call why that is right.
    */
  def public(routes: Routes[Any, Response]): ApiRoutes = ApiRoutes(routes, Set.empty)

  /**
    * Only for [[resourceserver.http.middleware.AuthMiddleware]], after it has added its check.
    */
  private[http] def behindAuthentication(
      routes: Routes[Any, Response],
      scopes: Set[ScopeToken]
  ): ApiRoutes = ApiRoutes(routes, scopes)

}
