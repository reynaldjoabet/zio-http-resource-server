package resourceserver.infra

import zio.*

object RetrySchedules {

  /**
    * For something that is needed before the server can start: after 0.5, 1, 2 and 4 seconds, then
    * every 5, for at most 2 minutes. Add `whileInput`, so that only what can go away by itself is
    * tried again.
    */
  val startupBackoff: Schedule[Any, Any, Any] =
    (Schedule.exponential(500.millis) || Schedule.spaced(5.seconds)).jittered.upTo(2.minutes)

}
