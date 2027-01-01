package resourceserver.infra

import zio.*
import zio.metrics.*
import zio.metrics.MetricKeyType.Histogram.Boundaries

/**
  * Measures the calls to what this server depends on: how long they take, and how many fail. Each
  * is also a part of the trace of its request, if there is one.
  */
object DependencyCallMetrics {

  /**
    * @param label
    *   the name in the metrics. Dashboards and alerts use it
    */
  enum Dependency(val label: String) derives CanEqual {

    // With the time that a call waits for a free connection
    case Database      extends Dependency("database")
    case Introspection extends Dependency("introspection")
    case SigningKeys   extends Dependency("signing_keys")

    private lazy val calls     = duration.tagged("dependency", label)
    private lazy val ok        = calls.tagged("result", "ok")
    private lazy val failed    = calls.tagged("result", "failed")
    private lazy val cancelled = calls.tagged("result", "cancelled")

    private[DependencyCallMetrics] def histogram(exit: Exit[Any, Any]): Metric.Histogram[Double] =
      exit match {
        case Exit.Success(_)                                => ok
        case Exit.Failure(cause) if cause.isInterruptedOnly => cancelled
        case Exit.Failure(_)                                => failed
      }

  }

  // The longest call is one to the authorization server, which is given up after 3 seconds
  private val duration = Metric.histogram(
    "dependency_call_duration_seconds",
    "Calls to the database and the authorization server",
    Boundaries.fromChunk(Chunk(0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5))
  )

  def timed[R, E, A](dependency: Dependency)(call: ZIO[R, E, A]): ZIO[R, E, A] =
    Tracing.span(dependency.label)(
      Clock.nanoTime.flatMap(startNanos =>
        call.onExit(exit =>
          Clock.nanoTime.flatMap(endNanos =>
            dependency.histogram(exit).update((endNanos - startNanos) / 1e9)
          )
        )
      )
    )

}
