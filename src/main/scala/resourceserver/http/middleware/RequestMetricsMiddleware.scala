package resourceserver.http.middleware

import zio.*
import zio.http.{Handler, Request, Response, Routes}
import zio.metrics.*
import zio.metrics.MetricKeyType.Histogram.Boundaries

import resourceserver.http.ApiRoutes

/**
  * Measures every request: how many there are for each route and status, how long they take, and
  * how many are worked on now.
  *
  * Not zio-http's `Middleware.metrics` (3.12.1), because it goes on counting a request as worked on
  * when the client hangs up.
  */
object RequestMetricsMiddleware {

  // The longest request is given up after 10 seconds
  private val duration = Metric.histogram(
    "http_request_duration_seconds",
    "Requests to the API. Those to /health are not in it",
    Boundaries.fromChunk(
      Chunk(0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10)
    )
  )

  private val active =
    Metric.gauge("http_requests_active", "Requests to the API that are worked on now")

  private val CommonStatuses = List(
    "200",
    "201",
    "204",
    "400",
    "401",
    "403",
    "404",
    "409",
    "413",
    "431",
    "500",
    "503",
    "cancelled"
  )

  /**
    * The labels are from the pattern of the route, such as `/accounts/{id}`, and not from the
    * request: a client could send any number of different paths, and each would take memory for
    * good.
    */
  def withMetrics(apiRoutes: ApiRoutes): ApiRoutes =
    apiRoutes.transform(routes =>
      Routes.fromIterable(routes.routes.map { route =>
        val labels = Set(
          MetricLabel("method", route.routePattern.method.render),
          MetricLabel("route", route.routePattern.pathCodec.render)
        )
        val routeDuration = duration.tagged(labels)
        val byStatus      =
          CommonStatuses.map(code => code -> routeDuration.tagged("status", code)).toMap
        val routeActive = active.tagged(labels)
        route.transform(handler =>
          Handler.scoped(
            Handler.fromFunctionZIO[Request](request =>
              measured(routeDuration, byStatus, routeActive, handler(request))
            )
          )
        )
      })
    )

  /**
    * Counted out again when the work ends in any way.
    */
  private def measured[R](
      duration: Metric.Histogram[Double],
      byStatus: Map[String, Metric.Histogram[Double]],
      active: Metric.Gauge[Double],
      work: ZIO[R, Response, Response]
  ): ZIO[R, Response, Response] =
    ZIO.acquireReleaseExitWith(active.increment *> Clock.nanoTime)(
      (startNanos: Long, exit: Exit[Response, Response]) =>
        active.decrement *> Clock.nanoTime.flatMap { endNanos =>
          val code      = status(exit)
          val histogram = byStatus.getOrElse(code, duration.tagged("status", code))
          histogram.update((endNanos - startNanos) / 1e9)
        }
    )(_ => work)

  private def status(exit: Exit[Response, Response]): String = exit match {
    case Exit.Success(response) => statusCode(response.status.code)
    case Exit.Failure(cause)    =>
      cause.failureOption.fold(if (cause.isInterruptedOnly) "cancelled" else "500")(response =>
        statusCode(response.status.code)
      )
  }

  private def statusCode(code: Int): String = code match {
    case 200   => "200"
    case 201   => "201"
    case 204   => "204"
    case 400   => "400"
    case 401   => "401"
    case 403   => "403"
    case 404   => "404"
    case 409   => "409"
    case 413   => "413"
    case 431   => "431"
    case 500   => "500"
    case 503   => "503"
    case other => other.toString
  }

}
