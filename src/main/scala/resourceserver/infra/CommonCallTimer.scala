package resourceserver.infra

import zio.*
import zio.metrics.*
import zio.metrics.MetricKeyType.Histogram.Boundaries

/**
  * Measures the calls to what this server depends on: how long they take, and how many fail.
  */
object CommonCallTimer {

  /**
    * @param label
    *   the name in the metrics. Dashboards and alerts use it
    */
  enum Dependency(val label: String) derives CanEqual {

    // With the time that a call waits for a free connection
    case Database      extends Dependency("database")
    case Introspection extends Dependency("introspection")
    case SigningKeys   extends Dependency("signing_keys")

  }

  // The longest call is one to the authorization server, which is given up after 3 seconds
  private val duration = Metric.histogram(
    "dependency_call_duration_seconds",
    "Calls to the database and the authorization server",
    Boundaries.fromChunk(Chunk(0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5))
  )

  def timed[R, E, A](dependency: Dependency)(call: ZIO[R, E, A]): ZIO[R, E, A] =
    Clock.nanoTime.flatMap(startNanos =>
      call.onExit(exit =>
        Clock.nanoTime.flatMap(endNanos =>
          duration
            .tagged("dependency", dependency.label)
            .tagged("result", result(exit))
            .update((endNanos - startNanos) / 1e9)
        )
      )
    )

  private def result(exit: Exit[Any, Any]): String = exit match {
    case Exit.Success(_) => "ok"
    // Given up by us, which says nothing about the other side
    case Exit.Failure(cause) if cause.isInterruptedOnly => "cancelled"
    case Exit.Failure(_)                                => "failed"
  }

}
