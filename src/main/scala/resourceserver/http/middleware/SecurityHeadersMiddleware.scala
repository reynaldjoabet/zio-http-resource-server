package resourceserver.http.middleware

import zio.http.{Handler, Request, Response}

import resourceserver.http.ApiRoutes

/**
  * Tells browsers to treat every answer as data: not to guess that it is a page or a script, to run
  * nothing in it, and to show it in no frame. The API is not for browsers, but anybody can open its
  * addresses in one. `Strict-Transport-Security` comes from the gateway, where TLS ends.
  */
object SecurityHeadersMiddleware {

  def withSecurityHeaders(routes: ApiRoutes): ApiRoutes =
    routes.transform(
      _.transform(handler =>
        Handler.scoped(
          Handler.fromFunctionZIO[Request](request =>
            handler(request).mapBoth(addHeaders, addHeaders)
          )
        )
      )
    )

  private def addHeaders(response: Response): Response =
    response
      .addHeader("X-Content-Type-Options", "nosniff")
      .addHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")

}
