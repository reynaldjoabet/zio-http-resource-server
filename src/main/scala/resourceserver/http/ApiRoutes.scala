package resourceserver.http

import zio.{Duration, UIO}
import zio.http.{Response, RoutePattern, Routes}

import resourceserver.model.ScopeToken

/**
  * Routes that someone decided about: they need an access token, or they are open to everybody on
  * purpose. The server only takes these, so a route whose protection was forgotten does not
  * compile.
  *
  * Protected ones come from `AuthMiddleware.protect` and carry every `ScopeToken` they require so
  * protected resource metadata stays in sync automatically.
  *
  * @param routes
  *   with their protection. For the server, and for tests that go through every route
  * @param scopes
  *   all scopes declared by protected routes in this collection
  */
final class ApiRoutes private (
    val routes: Routes[Any, Response],
    val scopes: Set[ScopeToken],
    private[resourceserver] val timeouts: Map[RoutePattern[?], Duration] = Map.empty
) {

  def ++(otherApiRoutes: ApiRoutes): ApiRoutes =
    ApiRoutes(
      routes ++ otherApiRoutes.routes,
      scopes ++ otherApiRoutes.scopes,
      timeouts ++ otherApiRoutes.timeouts
    )

  /**
    * Override the handler deadline for this group before combining it with other routes.
    */
  def withRequestTimeout(timeout: Duration): ApiRoutes = {
    require(
      !timeout.isNegative && !timeout.isZero && timeout.compareTo(Duration.Infinity) < 0,
      "Expected a finite positive request timeout"
    )
    ApiRoutes(
      routes,
      scopes,
      routes.routes.iterator.map(route => (route.routePattern: RoutePattern[?]) -> timeout).toMap
    )
  }

  /**
    * Changes the answers, and keeps the protection, the scopes and the time limits.
    */
  def mapResponses(change: Response => UIO[Response]): ApiRoutes =
    transform(_.transform[Any](_.mapZIO(change)))

  /**
    * For what holds for every route, such as a time limit. It must not add routes of a feature.
    */
  private[http] def transform(change: Routes[Any, Response] => Routes[Any, Response]): ApiRoutes =
    ApiRoutes(change(routes), scopes, timeouts)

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
  private[http] def authenticated(
      routes: Routes[Any, Response],
      scopes: Set[ScopeToken]
  ): ApiRoutes = ApiRoutes(routes, scopes)

}
