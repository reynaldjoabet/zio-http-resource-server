package resourceserver.infra

import zio.*
import zio.test.*

object DependencyBreakerSpec extends ZIOSpecDefault {

  def spec = suite("DependencyBreaker")(
    test("ignores late successes, admits only one probe and recovers after interruption") {
      for {
        breaker    <- DependencyBreaker.make("test", 2)
        early      <- Promise.make[Nothing, Unit]
        finish     <- Promise.make[Nothing, Unit]
        probe      <- Promise.make[Nothing, Unit]
        run         = (work: IO[String, Unit]) => breaker.protect[String, Unit]("paused", _ == "down")(work)
        old        <- run(early.succeed(()) *> finish.await).fork
        _          <- early.await
        first      <- run(ZIO.fail("down")).either
        second     <- run(ZIO.fail("down")).either
        _          <- finish.succeed(()) *> old.join
        paused     <- run(ZIO.unit).either
        _          <- TestClock.adjust(1.second)
        checking   <- run(probe.succeed(()) *> ZIO.never).fork
        _          <- probe.await
        concurrent <- run(ZIO.unit).either
        _          <- checking.interrupt
        blocked    <- run(ZIO.unit).either
        _          <- TestClock.adjust(1.second)
        _          <- run(ZIO.unit)
        normal     <- run(ZIO.unit).either
      } yield assertTrue(
        first == Left("down"),
        second == Left("down"),
        paused == Left("paused"),
        concurrent == Left("paused"),
        blocked == Left("paused"),
        normal.isRight
      )
    },
    test("an error that does not count ends the pause, because the other side answered") {
      for {
        breaker <- DependencyBreaker.make("test", 2)
        run      = (work: IO[String, Unit]) => breaker.protect[String, Unit]("paused", _ == "down")(work)
        _       <- run(ZIO.fail("down")).either.repeatN(1)
        paused  <- run(ZIO.unit).either
        _       <- TestClock.adjust(1.second)
        probe   <- run(ZIO.fail("bad token")).either
        next    <- run(ZIO.unit).either
      } yield assertTrue(
        paused == Left("paused"),
        probe == Left("bad token"),
        next.isRight
      )
    }
  ) @@ TestAspect.timeout(10.seconds)

}
