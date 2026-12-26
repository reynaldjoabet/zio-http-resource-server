package resourceserver.http.middleware

import zio.*
import zio.http.{handler, trailing, Handler, Method, Request, Response, Routes}

import resourceserver.http.error.ApiError

/**
  * What holds for every route: a time limit, a limit on the headers and on the requests at the same
  * moment, and an answer when there is no route or something breaks.
  */
object RouteLimitsMiddleware {

  private val RequestTimeout: Duration = 10.seconds
  // All headers of a request together. A token and a proof fit easily
  private val MaxHeaderBytes: Int = 16 * 1024

  /**
    * With the limits and the answers for what goes wrong. Used for all routes except those about
    * the health of the server.
    */
  def withLimits(
      routes: Routes[Any, Response],
      requestLimitMiddleware: RequestLimitMiddleware,
      timeout: Duration = RequestTimeout
  ): Routes[Any, Response] = {
    val allRoutes = routes ++ Routes(
      Method.ANY / trailing -> handler((_: Request) => ApiError.NotFound.response)
    )
    val limitedRoutes = allRoutes @@ requestLimitMiddleware.limitConcurrency
    limitedRoutes.transform(handler =>
      Handler.scoped(
        Handler.fromFunctionZIO[Request](request =>
          (if (headerBytes(request) > MaxHeaderBytes)
             ZIO.succeed(ApiError.HeadersTooLarge.response)
           else handler(request))
            // The place in the limiter is only free when the work has really ended
            .disconnect
            .timeoutTo(ApiError.TookTooLong.response)(identity)(timeout)
            .catchAllCause(cause =>
              cause.failureOrCause match {
                case Left(response) => ZIO.succeed(response)
                case Right(defect)  =>
                  ZIO.logErrorCause("Request failed", defect).as(ApiError.Internal.response)
              }
            )
        )
      )
    )
  }

  private def headerBytes(request: Request): Int =
    request.headers.iterator
      .map(header => header.headerName.length + header.renderedValue.length)
      .sum

}
