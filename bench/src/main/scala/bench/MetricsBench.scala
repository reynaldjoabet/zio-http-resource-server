package bench

import java.util.concurrent.TimeUnit

import zio.{Runtime, Unsafe, ZIO}
import zio.http.{handler, Method, Request, Response, Routes}

import org.openjdk.jmh.annotations.*
import resourceserver.http.middleware.RequestMetricsMiddleware
import resourceserver.http.ApiRoutes
import resourceserver.infra.CommonCallTimer

/**
  * Measure the instrumentation around a minimal handler and a completed database call.
  */
@State(Scope.Benchmark)
@BenchmarkMode(Array(Mode.AverageTime))
@OutputTimeUnit(TimeUnit.MICROSECONDS)
class MetricsBench {

  private val runtime = Runtime.default
  private val input   = Request.get("/bench")

  private val routes = RequestMetricsMiddleware
    .withMetrics(
      ApiRoutes.public(Routes(Method.GET / "bench" -> handler(Response.ok)))
    )
    .routes

  private def run[A](effect: zio.UIO[A]): A =
    Unsafe.unsafe(implicit unsafe => runtime.unsafe.run(effect).getOrThrowFiberFailure())

  @Benchmark
  def request(): Response =
    run(ZIO.scoped(routes.runZIO(input)))

  @Benchmark
  def database(): Unit =
    run(CommonCallTimer.timed(CommonCallTimer.Dependency.Database)(ZIO.unit))

}
