package resourceserver.infra

import zio.*
import zio.test.*

object CommonLogLimiterSpec extends ZIOSpecDefault {

  /**
    * The `skipped` of each line that was written since then.
    */
  private def linesAfter(logOffset: Int) =
    ZTestLogger.logOutput.map(_.drop(logOffset).toList.map(_.annotations.get("skipped")))

  def spec = suite("CommonLogLimiter")(
    test("writes so many lines in a second, and says later how many it left out") {
      for {
        logOffset        <- ZTestLogger.logOutput.map(_.size)
        logLimiter       <- CommonLogLimiter.make(3)
        line              = logLimiter.limit(ZIO.logInfo("Refused"))
        _                <- line.repeatN(9)
        firstWindowSkips <- linesAfter(logOffset)
        _                <- TestClock.adjust(1.second)
        _                <- line.repeatN(1)
        skippedCounts    <- linesAfter(logOffset)
      } yield assertTrue(
        firstWindowSkips == List(None, None, None),
        skippedCounts.drop(3) == List(Some("7"), None)
      )
    },
    test("does not write more when many fibers log at once") {
      for {
        logLimiter <- CommonLogLimiter.make(10)
        written    <- Ref.make(0)
        _          <- ZIO.foreachParDiscard(1 to 1000)(_ => logLimiter.limit(written.update(_ + 1)))
        count      <- written.get
      } yield assertTrue(count == 10)
    }
  ) @@ TestAspect.sequential @@ TestAspect.silentLogging

}
