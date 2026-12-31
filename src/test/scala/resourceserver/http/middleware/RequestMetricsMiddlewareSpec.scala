package resourceserver.http.middleware

import zio.*
import zio.http.{handler, Method, Request, Response, Routes, Status}
import zio.metrics.MetricState
import zio.test.*

import resourceserver.http.ApiRoutes

object RequestMetricsMiddlewareSpec extends ZIOSpecDefault {

  /**
    * The number for a route, whose name only one test uses: all tests share the metrics.
    */
  private def number(name: String, labels: (String, String)*): UIO[Double] =
    ZIO.metrics.map(
      _.metrics.toList
        .filter(pair =>
          pair.metricKey.name == name &&
            labels.forall((key, value) =>
              pair.metricKey.tags.exists(tag => tag.key == key && tag.value == value)
            )
        )
        .map(_.metricState)
        .collect {
          case gauge: MetricState.Gauge         => gauge.value
          case histogram: MetricState.Histogram => histogram.count.toDouble
        }
        .sum
    )

  private def count(route: String, status: String) =
    number("http_request_duration_seconds", "route" -> route, "status" -> status)

  private def active(route: String) = number("http_requests_active", "route" -> route)

  private def send(routes: Routes[Any, Response], path: String) =
    ZIO.scoped(routes.runZIO(Request.get(path)))

  def spec = suite("RequestMetricsMiddleware")(
    test("counts requests by the pattern of the route, and not by the path that was sent") {
      val routes = RequestMetricsMiddleware
        .withMetrics(
          ApiRoutes.public(
            Routes(
              Method.GET / "by-pattern" / zio.http.string("id") -> handler(
                (id: String, _: Request) =>
                  if (id == "none") Response.status(Status.NotFound) else Response.ok
              )
            )
          )
        )
        .routes
      for {
        _             <- ZIO.foreachDiscard(List("a", "b", "none"))(id => send(routes, s"/by-pattern/$id"))
        successCount  <- count("/by-pattern/{id}", "200")
        notFoundCount <- count("/by-pattern/{id}", "404")
        labels        <- ZIO.metrics.map(_.metrics.flatMap(_.metricKey.tags.map(_.value)))
      } yield assertTrue(
        successCount == 2.0,
        notFoundCount == 1.0,
        !labels.exists(_.startsWith("/by-pattern/a"))
      )
    },
    test("a request whose client hangs up is not counted as worked on any more") {
      for {
        begun <- Promise.make[Nothing, Unit]
        routes =
          RequestMetricsMiddleware
            .withMetrics(
              ApiRoutes.public(
                Routes(
                  Method.GET / "hang-up" -> handler(begun.succeed(()) *> ZIO.never.as(Response.ok))
                )
              )
            )
            .routes
        request   <- send(routes, "/hang-up").fork
        _         <- begun.await
        during    <- active("/hang-up")
        _         <- request.interrupt
        after     <- active("/hang-up")
        cancelled <- count("/hang-up", "cancelled")
      } yield assertTrue(during == 1.0, after == 0.0, cancelled == 1.0)
    },
    test("records a defect combined with interruption as 500 rather than cancelled") {
      val routes = RequestMetricsMiddleware
        .withMetrics(
          ApiRoutes.public(
            Routes(
              Method.GET / "defect-and-interrupt" -> handler(
                ZIO.failCause(
                  Cause.die(IllegalStateException("crash")) && Cause.interrupt(FiberId.None)
                )
              )
            )
          )
        )
        .routes
      for {
        _         <- send(routes, "/defect-and-interrupt").exit
        after     <- active("/defect-and-interrupt")
        crashed   <- count("/defect-and-interrupt", "500")
        cancelled <- count("/defect-and-interrupt", "cancelled")
      } yield assertTrue(after == 0.0, crashed == 1.0, cancelled == 0.0)
    }
  ) @@ TestAspect.timeout(20.seconds)

}
