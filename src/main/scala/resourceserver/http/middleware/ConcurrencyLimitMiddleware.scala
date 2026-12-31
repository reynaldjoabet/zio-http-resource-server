package resourceserver.http.middleware

import zio.*
import zio.http.{Handler, Middleware, Response, Routes}
import zio.metrics.Metric

import resourceserver.http.error.{ApiError, ApiErrorMetrics}
import resourceserver.model.ConcurrentRequestLimit

/**
  * Works on a limited number of requests at the same moment. One more is refused at once and does
  * not wait: behind a queue, most answers would come after the client has given up.
  *
  * The server reads the whole body before a request gets here, so slow clients take no places.
  */
final class ConcurrencyLimitMiddleware private (permits: Semaphore) {

  val limitConcurrency: Middleware[Any] = new Middleware[Any] {
    def apply[Env1 <: Any, Err](routes: Routes[Env1, Err]): Routes[Env1, Err] =
      routes.transform[Env1](handler =>
        Handler.scoped(Handler.fromFunctionZIO(request => withPermit(handler(request))))
      )
  }

  /**
    * The place is given back when the work ends in any way.
    */
  private def withPermit[R](work: ZIO[R, Response, Response]): ZIO[R, Response, Response] =
    permits.tryWithPermit(work).flatMap {
      case Some(response) => ZIO.succeed(response)
      case None           =>
        val overloaded = ApiError.Overloaded(ApiError.OverloadReason.Concurrency)
        ApiErrorMetrics.count(overloaded).as(overloaded.response)
    }

}

object ConcurrencyLimitMiddleware {

  private val maxConcurrentRequests = Metric.gauge(
    "http_concurrent_requests_max",
    "Maximum number of API requests worked on at the same moment"
  )

  def make(concurrentRequestLimit: ConcurrentRequestLimit): UIO[ConcurrencyLimitMiddleware] =
    maxConcurrentRequests.set(concurrentRequestLimit.toDouble) *>
      Semaphore.make(concurrentRequestLimit.toLong).map(ConcurrencyLimitMiddleware(_))

}
