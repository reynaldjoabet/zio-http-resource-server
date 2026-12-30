package resourceserver.infra

import zio.{Clock, Ref, UIO, ZIO}

/**
  * Writes a limited number of lines in each second, for lines that somebody outside can cause:
  * otherwise they decide how much is logged, which costs money and hides what matters.
  *
  * The first line that is written after others were left out says how many, as `skipped`.
  */
final class CommonLogLimiter private (state: Ref[CommonLogLimiter.State], linesPerSecond: Int) {

  import CommonLogLimiter.*

  def limit(line: UIO[Unit]): UIO[Unit] =
    Clock.nanoTime
      .flatMap(now => state.modify(admit(_, Math.floorDiv(now, NanosPerSecond))))
      .flatMap {
        case Outcome.Write(0)       => line
        case Outcome.Write(skipped) => line @@ LogContext.details("skipped" -> skipped)
        case Outcome.Skip           => ZIO.unit
      }

  private def admit(beforeState: State, observed: Long): (Outcome, State) = {
    // A fiber can read the clock before another fiber and reach the Ref after it.
    val second  = math.max(observed, beforeState.second)
    val written = if (beforeState.second == second) beforeState.written else 0
    if (written < linesPerSecond)
      (Outcome.Write(beforeState.skipped), State(second, written + 1, skipped = 0))
    else (Outcome.Skip, beforeState.copy(skipped = beforeState.skipped + 1))
  }

}

object CommonLogLimiter {

  private final case class State(second: Long, written: Int, skipped: Long)

  private enum Outcome derives CanEqual {

    case Write(skipped: Long)
    case Skip

  }

  private val NanosPerSecond = 1_000_000_000L

  def make(linesPerSecond: Int): UIO[CommonLogLimiter] =
    Ref.make(State(Long.MinValue, 0, 0)).map(CommonLogLimiter(_, linesPerSecond))

}
