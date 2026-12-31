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
final class ConcurrencyLimitMiddleware private (
    activeRequests: Ref[Int],
    limit: ConcurrentRequestLimit
) {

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
    ZIO.acquireReleaseWith(tryAcquire)(acquired => activeRequests.update(_ - 1).when(acquired)) {
      acquired =>
        if (acquired) work
        else {
          val busy = ApiError.Overloaded(ApiError.OverloadReason.Concurrency)
          ApiErrorMetrics.count(busy).as(busy.response)
        }
    }

  private val tryAcquire: UIO[Boolean] =
    activeRequests.modify(count => if (count < limit) (true, count + 1) else (false, count))

}

object ConcurrencyLimitMiddleware {

  private val maxConcurrentRequests = Metric.gauge(
    "http_concurrent_requests_max",
    "Maximum number of API requests worked on at the same moment"
  )

  def make(concurrentRequestLimit: ConcurrentRequestLimit): UIO[ConcurrencyLimitMiddleware] =
    maxConcurrentRequests.set(concurrentRequestLimit.toDouble) *>
      Ref.make(0).map(ConcurrencyLimitMiddleware(_, concurrentRequestLimit))

}
