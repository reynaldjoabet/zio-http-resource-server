package resourceserver.http.middleware

import zio.*
import zio.http.{handler, trailing, Handler, Method, Request, Response, Routes}

import resourceserver.http.error.{ApiError, RefusalCounter}
import resourceserver.http.ApiRoutes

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
    *
    * @param cheapRoutes
    *   answers that cost next to nothing. They take no place in the limiter, so they are still
    *   given when the server is busy
    */
  def withLimits(
      routes: ApiRoutes,
      requestLimitMiddleware: RequestLimitMiddleware,
      cheapRoutes: ApiRoutes = ApiRoutes.empty,
      timeout: Duration = RequestTimeout
  ): ApiRoutes = {
    val allRoutes = routes.transform(
      _ @@ requestLimitMiddleware.limitConcurrency
    ) ++ cheapRoutes ++ ApiRoutes.public(
      Routes(
        Method.ANY / trailing -> handler((_: Request) => refuse(ApiError.NotFound))
      )
    )
    allRoutes.transform(
      _.transform(handler =>
        Handler.scoped(
          Handler.fromFunctionZIO[Request](request =>
            (if (headerBytes(request) > MaxHeaderBytes)
               refuse(ApiError.HeadersTooLarge)
             else handler(request))
              // Return on timeout while the handler holds its permit through cleanup.
              .disconnect
              .timeoutTo(refuse(ApiError.TookTooLong))(ZIO.succeed(_))(timeout)
              .flatten
              .catchAllCause(cause =>
                cause.failureOrCause match {
                  case Left(response) => ZIO.succeed(response)
                  case Right(defect)  =>
                    ZIO.logErrorCause("Request failed", defect) *> refuse(ApiError.Internal)
                }
              )
          )
        )
      )
    )
  }

  private def refuse(apiError: ApiError): UIO[Response] =
    RefusalCounter.count(apiError).as(apiError.response)

  private def headerBytes(request: Request): Int =
    request.headers.iterator
      .map(header => header.headerName.length + header.renderedValue.length)
      .sum

}
