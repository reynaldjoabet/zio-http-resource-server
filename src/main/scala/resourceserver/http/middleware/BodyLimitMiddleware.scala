package resourceserver.http.middleware

import zio.*
import zio.http.{Handler, Header, Request, Response}

import resourceserver.http.{ApiRoutes, LargeBodies}
import resourceserver.http.error.{ApiError, RefusalCounter}
import resourceserver.model.ByteLimit

/**
  * Refuses a body over [[UsualLimit]] on every route that does not take one, before anything of it
  * is read. A smaller body is already in memory here.
  */
object BodyLimitMiddleware {

  /**
    * For every body that is not one of the [[LargeBodies]].
    */
  val UsualLimit: ByteLimit = ByteLimit(64 * 1024)

  /**
    * Around all routes, also those about the health of the server.
    */
  def withBodyLimit(largeBodies: LargeBodies)(routes: ApiRoutes): ApiRoutes =
    routes.transform(
      _.transform(handler =>
        Handler.scoped(
          Handler.fromFunctionZIO[Request](request =>
            if (isAllowed(largeBodies, request)) handler(request) else refuse
          )
        )
      )
    )

  // A body without a length is never larger than the usual limit: the server has already counted it
  private def isAllowed(largeBodies: LargeBodies, request: Request): Boolean =
    request.body.knownContentLength.forall(length =>
      length <= UsualLimit.toLong || (length <= largeBodies.limit.toLong && largeBodies.isTakenBy(
        request
      ))
    )

  // The rest of the body is still on its way, so nothing else can come on this connection
  private val refuse: UIO[Response] =
    RefusalCounter
      .count(ApiError.BodyTooLarge)
      .as(ApiError.BodyTooLarge.response.addHeader(Header.Connection.Close))

}
