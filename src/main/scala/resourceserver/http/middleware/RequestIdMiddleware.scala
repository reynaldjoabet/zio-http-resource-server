package resourceserver.http.middleware

import java.util.concurrent.ThreadLocalRandom
import java.util.UUID

import zio.*
import zio.http.{Handler, Request}

import resourceserver.http.ApiRoutes
import resourceserver.model.RequestId

/**
  * Gives each request an id, which is in every line that is logged for it and in the answer. So
  * what a client reports can be found in the logs, although the answer does not say which check
  * failed.
  *
  * The id that a proxy sends is used, so that its logs have the same one. One that is not well
  * formed is replaced. It is no proof of anything, because a client can send one as well.
  */
object RequestIdMiddleware {

  private val HeaderName = "X-Request-Id"

  def withRequestId(routes: ApiRoutes): ApiRoutes =
    routes.transform(
      _.transform(handler =>
        Handler.scoped(
          Handler.fromFunctionZIO[Request](request =>
            requestIdOf(request).flatMap(id =>
              ZIO.logAnnotate("requestId", id)(
                handler(request).mapBoth(
                  _.addHeader(HeaderName, id: String),
                  _.addHeader(HeaderName, id: String)
                )
              )
            )
          )
        )
      )
    )

  private def requestIdOf(request: Request): UIO[RequestId] = {
    val values = request.headers.rawHeaders(HeaderName).iterator
    if (!values.hasNext) newRequestId
    else {
      val value = values.next()
      if (values.hasNext) newRequestId
      else RequestId.either(value).fold(_ => newRequestId, ZIO.succeed(_))
    }
  }

  private val newRequestId: UIO[RequestId] = ZIO.succeed {
    val rng = ThreadLocalRandom.current()
    val msb = (rng.nextLong() & 0xffffffffffff0fffL) | 0x0000000000004000L
    val lsb = (rng.nextLong() & 0x3fffffffffffffffL) | 0x8000000000000000L
    RequestId.assume(new UUID(msb, lsb).toString)
  }

}
