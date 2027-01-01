package resourceserver.infra

import zio.*
import zio.metrics.Metric

/**
  * Only actual upstream attempts count. After a pause exactly one caller probes recovery.
  *
  * A failure that does not count, such as an error about one token, shows that the other side
  * answers. So it ends a row of failures, and a pause, just as a success does.
  */
private[resourceserver] final class DependencyBreaker private (
    state: Ref[DependencyBreaker.State],
    threshold: Int,
    dependency: String
) {

  import DependencyBreaker.*

  private val rejected =
    Metric.counter("dependency_circuit_rejections_total").tagged("dependency", dependency)

  def protect[E, A](unavailable: => E, counts: E => Boolean)(call: IO[E, A]): IO[E, A] =
    ZIO.uninterruptibleMask { restore =>
      Clock.nanoTime.flatMap { now =>
        state
          .modify {
            case s: Closed                                      => (Some(s.generation), s)
            case Open(start) if now - start >= Cooldown.toNanos =>
              val generation = new Object
              (Some(generation), Probe(generation))
            case s => (None, s)
          }
          .flatMap {
            case None             => rejected.increment *> ZIO.fail(unavailable)
            case Some(generation) =>
              restore(call).onExit { exit =>
                val failure  = exit.causeOption.flatMap(_.failureOption)
                val failed   = failure.exists(counts)
                val answered = exit.isSuccess || failure.exists(!counts(_))
                Clock.nanoTime.flatMap { end =>
                  state.update {
                    // Completions from before an outage cannot affect a later recovery.
                    case previous @ Closed(current, n) if current eq generation =>
                      if (failed && n + 1 >= threshold) Open(end)
                      else if (failed) Closed(current, n + 1)
                      else if (answered && n > 0) Closed(current, 0)
                      else previous
                    case Probe(current) if current eq generation =>
                      if (answered) Closed(new Object, 0) else Open(end)
                    case other => other
                  }
                }
              }
          }
      }
    }

}

private[resourceserver] object DependencyBreaker {

  private val Cooldown = 1.second
  private sealed trait State
  private final case class Closed(generation: Object, failures: Int) extends State
  private final case class Open(start: Long)                         extends State
  private final case class Probe(generation: Object)                 extends State

  def make(dependency: String, threshold: Int): UIO[DependencyBreaker] =
    Ref.make[State](Closed(new Object, 0)).map(new DependencyBreaker(_, threshold, dependency))

}
