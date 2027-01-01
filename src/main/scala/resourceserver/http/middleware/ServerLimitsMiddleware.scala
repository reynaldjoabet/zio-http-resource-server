package resourceserver.http.middleware

import zio.*
import zio.http.{handler, trailing, Handler, Method, Request, Response, Routes}

import resourceserver.http.error.{ApiError, ApiErrorMetrics}
import resourceserver.http.ApiRoutes

/**
  * What holds for every route: a time limit, a limit on the headers and on the requests at the same
  * moment, and an answer when there is no route or something breaks.
  */
object ServerLimitsMiddleware {

  private val RequestTimeout: Duration = 10.seconds
  // All headers of a request together. A token and a proof fit easily
  private val MaxHeaderBytes: Int = 16 * 1024

  /**
    * With the limits and the answers for what goes wrong. Used for all routes except those about
    * the health of the server.
    *
    * @param concurrencyExemptRoutes
    *   answers that cost next to nothing. They take no place in the limiter, so they are still
    *   given when the server is busy
    */
  def withLimits(
      routes: ApiRoutes,
      concurrencyLimitMiddleware: ConcurrencyLimitMiddleware,
      concurrencyExemptRoutes: ApiRoutes = ApiRoutes.empty,
      timeout: Duration = RequestTimeout
  ): ApiRoutes = {
    val allRoutes = routes.transform(
      _ @@ concurrencyLimitMiddleware.limitConcurrency
    ) ++ concurrencyExemptRoutes ++ ApiRoutes.public(
      Routes(
        Method.ANY / trailing -> handler((_: Request) => respondWithError(ApiError.RouteNotFound))
      )
    )
    allRoutes.transform(routes =>
      Routes.fromIterable(routes.routes.map { route =>
        val deadline = allRoutes.timeouts.getOrElse(route.routePattern, timeout)
        route.transform(handler =>
          Handler.scoped(
            Handler.fromFunctionZIO[Request](request =>
              if (headersTooLarge(request)) respondWithError(ApiError.HeadersTooLarge)
              else
                handler(request)
                  // Return on timeout while the handler holds its permit through cleanup.
                  .disconnect
                  .timeout(deadline)
                  .someOrElseZIO(respondWithError(ApiError.TimedOut))
                  .catchAllCause(cause =>
                    cause.failureOrCause match {
                      case Left(response) => ZIO.succeed(response)
                      case Right(defect)  =>
                        ZIO.logErrorCause("Request failed", defect) *> respondWithError(
                          ApiError.Internal
                        )
                    }
                  )
            )
          )
        )
      })
    )
  }

  private def respondWithError(apiError: ApiError): UIO[Response] =
    ApiErrorMetrics.count(apiError).as(apiError.response)

  private def headersTooLarge(request: Request): Boolean = {
    var remaining = MaxHeaderBytes
    val headers   = request.headers.iterator
    while (remaining >= 0 && headers.hasNext) {
      val header = headers.next()
      remaining -= header.headerName.length + header.renderedValue.length
    }
    remaining < 0
  }

}
