package resourceserver.http

import zio.http.{Response, Routes}

/**
  * Routes that someone decided about: they need an access token, or they are open to everybody on
  * purpose. The server only takes these, so a route whose protection was forgotten does not
  * compile.
  *
  * Protected ones come from [[resourceserver.http.middleware.AuthMiddleware.protect]].
  *
  * @param routes
  *   with their protection. For the server, and for tests that go through every route
  */
final class ApiRoutes private (val routes: Routes[Any, Response]) {

  def ++(otherApiRoutes: ApiRoutes): ApiRoutes = new ApiRoutes(routes ++ otherApiRoutes.routes)

  /**
    * For what holds for every route, such as a time limit. It must not add routes of a feature.
    */
  private[http] def transform(change: Routes[Any, Response] => Routes[Any, Response]): ApiRoutes =
    new ApiRoutes(change(routes))

}

object ApiRoutes {

  val empty: ApiRoutes = new ApiRoutes(Routes.empty)

  /**
    * Anybody can use these, without a token. Say at the call why that is right.
    */
  def public(routes: Routes[Any, Response]): ApiRoutes = new ApiRoutes(routes)

  /**
    * Only for [[resourceserver.http.middleware.AuthMiddleware]], after it has added its check.
    */
  private[http] def behindAuthentication(routes: Routes[Any, Response]): ApiRoutes = new ApiRoutes(
    routes
  )

}
