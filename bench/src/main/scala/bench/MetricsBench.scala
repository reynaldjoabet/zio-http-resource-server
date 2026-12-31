package bench

import java.util.concurrent.TimeUnit

import zio.{Runtime, Unsafe, ZIO}
import zio.http.{handler, Method, Request, Response, Routes}

import org.openjdk.jmh.annotations.*
import resourceserver.http.middleware.*
import resourceserver.http.ApiRoutes
import resourceserver.infra.DependencyCallMetrics
import resourceserver.model.{ByteLimit, ConcurrentRequestLimit}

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

  // Keep setup outside the measured effect. Includes request IDs, limits, timing and headers.
  private val wrapped = {
    val limits  = run(ConcurrencyLimitMiddleware.make(ConcurrentRequestLimit(200)))
    val answers = run(LargeResponseMiddleware.make(ByteLimit(64 * 1024 * 1024)))
    val api     = ApiRoutes.public(Routes(Method.GET / "bench" -> handler(Response.ok)))
    SecurityHeadersMiddleware
      .withSecurityHeaders(
        RequestIdMiddleware.withRequestId(
          RequestMetricsMiddleware.withMetrics(
            answers.withResponseBufferLimit(ServerLimitsMiddleware.withLimits(api, limits))
          )
        )
      )
      .routes
  }

  private def run[A](effect: zio.UIO[A]): A =
    Unsafe.unsafe(implicit unsafe => runtime.unsafe.run(effect).getOrThrowFiberFailure())

  @Benchmark
  def request(): Response =
    run(ZIO.scoped(routes.runZIO(input)))

  @Benchmark
  def middleware(): Response = run(ZIO.scoped(wrapped.runZIO(input)))

  @Benchmark
  def database(): Unit =
    run(DependencyCallMetrics.timed(DependencyCallMetrics.Dependency.Database)(ZIO.unit))

}
