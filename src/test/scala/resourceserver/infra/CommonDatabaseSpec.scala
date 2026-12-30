package resourceserver.infra

import java.sql.SQLException

import zio.*
import zio.test.*

object CommonDatabaseSpec extends ZIOSpecDefault {

  def spec = suite("CommonDatabase")(
    test("shutdown interrupts the retry delay when the database is unavailable") {
      for {
        attempts <- Ref.make(0)
        open      = attempts.update(_ + 1) *> ZIO.fail(new SQLException("unavailable", "08001"))
        startup  <- ZIO.scoped(CommonDatabase.acquirePool(open)).fork
        _        <- TestClock.adjust(Duration.Zero)
        delays   <- TestClock.sleeps
        _        <- startup.interruptFork
        // Allow an incorrectly masked retry loop to finish and fail the assertion.
        _     <- TestClock.adjust(3.minutes)
        exit  <- startup.await
        count <- attempts.get
      } yield assertTrue(delays.nonEmpty, exit.isInterrupted, count == 1)
    }
  ) @@ TestAspect.timeout(10.seconds)

}
