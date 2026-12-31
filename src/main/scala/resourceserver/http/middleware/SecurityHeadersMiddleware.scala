package resourceserver.http.middleware

import zio.http.{Header, Headers, Response}

import resourceserver.http.ApiRoutes

/**
  * Tells browsers to treat every answer as data: not to guess that it is a page or a script, to run
  * nothing in it, and to show it in no frame. The API is not for browsers, but anybody can open its
  * addresses in one. `Strict-Transport-Security` comes from the gateway, where TLS ends.
  */
object SecurityHeadersMiddleware {

  private val securityHeaders = Headers(
    Header.Custom("X-Content-Type-Options", "nosniff"),
    Header.Custom("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
  )

  def withSecurityHeaders(routes: ApiRoutes): ApiRoutes =
    routes.transform(_.transform(_.mapError(addHeaders).map(addHeaders)))

  private def addHeaders(response: Response): Response =
    response.addHeaders(securityHeaders)

}
