package resourceserver.http.middleware

import zio.*
import zio.http.{Handler, Header, Request, Response}

import resourceserver.http.{ApiRoutes, LargeBodyPolicy}
import resourceserver.http.error.{ApiError, ApiErrorMetrics}
import resourceserver.model.ByteLimit

/**
  * Refuses a body over [[DefaultLimit]] on every route that does not take one, before anything of
  * it is read. A smaller body is already in memory here.
  */
object BodyLimitMiddleware {

  /**
    * For every body that is not one of the [[LargeBodyPolicy]].
    */
  val DefaultLimit: ByteLimit = ByteLimit(64 * 1024)

  /**
    * Around all routes, also those about the health of the server.
    */
  def withBodyLimit(largeBodies: LargeBodyPolicy)(routes: ApiRoutes): ApiRoutes =
    routes.transform(
      _.transform(handler =>
        Handler.scoped(
          Handler.fromFunctionZIO[Request](request =>
            if (isWithinLimit(largeBodies, request)) handler(request) else bodyTooLargeResponse
          )
        )
      )
    )

  // A body without a length is never larger than the usual limit: the server has already counted it
  private def isWithinLimit(largeBodies: LargeBodyPolicy, request: Request): Boolean =
    request.body.knownContentLength.forall(length =>
      length <= DefaultLimit.toLong || (length <= largeBodies.limit.toLong && largeBodies.matches(
        request
      ))
    )

  // The rest of the body is still on its way, so nothing else can come on this connection
  private val bodyTooLargeResponse: UIO[Response] =
    ApiErrorMetrics
      .count(ApiError.BodyTooLarge)
      .as(ApiError.BodyTooLarge.response.addHeader(Header.Connection.Close))

}
