package resourceserver.http.middleware

import java.util.concurrent.ThreadLocalRandom
import java.util.UUID

import zio.*
import zio.http.{Handler, Request}

import resourceserver.config.RequestIdSource
import resourceserver.http.{ApiRoutes, RequestIds}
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

  def withRequestId(routes: ApiRoutes): ApiRoutes =
    withRequestId(RequestIdSource.RequestId, routes)

  def withRequestId(source: RequestIdSource, routes: ApiRoutes): ApiRoutes =
    routes.transform(
      _.transform(handler =>
        Handler.scoped(
          Handler.fromFunctionZIO[Request](request =>
            requestIdOf(source, request).flatMap(id =>
              ZIO.logAnnotate(RequestIds.Annotation, id)(
                handler(request).mapBoth(
                  _.updateHeaders(RequestIds.withId(_, id)),
                  _.updateHeaders(RequestIds.withId(_, id))
                )
              )
            )
          )
        )
      )
    )

  private def requestIdOf(source: RequestIdSource, request: Request): UIO[RequestId] =
    if (source == RequestIdSource.Generate) newRequestId
    else {
      val primary = request.headers.rawHeaders(RequestIds.HeaderName)
      // A malformed or repeated primary header must not let a second header choose the id.
      val values =
        if (primary.isEmpty && source == RequestIdSource.RequestIdOrCorrelationId)
          request.headers.rawHeaders("X-Correlation-Id")
        else primary
      if (values.length != 1) newRequestId
      else RequestId.either(values.head).fold(_ => newRequestId, ZIO.succeed(_))
    }

  private val newRequestId: UIO[RequestId] = ZIO.succeed {
    val rng = ThreadLocalRandom.current()
    val msb = (rng.nextLong() & 0xffffffffffff0fffL) | 0x0000000000004000L
    val lsb = (rng.nextLong() & 0x3fffffffffffffffL) | 0x8000000000000000L
    RequestId.assume(new UUID(msb, lsb).toString)
  }

}
