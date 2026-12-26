package resourceserver.http.health

import zio.*
import zio.http.{handler, Method, Response, Routes, Server}
import zio.test.*

import resourceserver.testkit.TestHttpClient
import resourceserver.testkit.TestHttpClient.send

object ReadinessDrainSpec extends ZIOSpecDefault {

  def spec = suite("ReadinessDrain")(
    test("while it drains it is alive but not ready, finishes what was started, and then stops") {
      for {
        port  <- TestHttpClient.freePort
        begun <- Promise.make[Nothing, Unit]
        slow   = Routes(
                 Method.GET / "slow" -> handler(
                   begun.succeed(()) *> ZIO.sleep(3.seconds).as(Response.text("done"))
                 )
               )
        config  = Server.Config.default.port(port).gracefulShutdownTimeout(5.seconds)
        server <- ReadinessDrain
                    .serve(2.seconds)(draining => HealthRoutes.routes(draining) ++ slow)
                    .provideLayer(ZLayer.succeed(config) >>> Server.live)
                    .fork
        before <- send(port, "/health/ready")
                    .retry(Schedule.spaced(50.millis) && Schedule.recurs(100))
        request  <- send(port, "/slow").fork
        _        <- begun.await
        stopping <- server.interrupt.fork
        ready    <- send(port, "/health/ready").repeatUntil(_.status == 503).timeout(1.second)
        live     <- send(port, "/health/live")
        done     <- request.join
        _        <- stopping.join
        after    <- send(port, "/health/live").either
      } yield assertTrue(
        before.status == 200,
        ready.isDefined,
        live.status == 200,
        done.body == "done",
        after.isLeft
      )
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging @@ TestAspect.timeout(30.seconds)

}
