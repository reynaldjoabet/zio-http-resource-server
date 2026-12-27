package resourceserver.http.health

import zio.*
import zio.http.{handler, Method, Response, Routes, Server}
import zio.test.*

import resourceserver.http.ApiRoutes
import resourceserver.model.Port
import resourceserver.testkit.TestHttpClient.send

object ReadinessDrainSpec extends ZIOSpecDefault {

  def spec = suite("ReadinessDrain")(
    test("while it drains it is alive but not ready, finishes what was started, and then stops") {
      for {
        begun     <- Promise.make[Nothing, Unit]
        listening <- Promise.make[Nothing, Port]
        slow       = Routes(
                 Method.GET / "slow" -> handler(
                   begun.succeed(()) *> ZIO.sleep(3.seconds).as(Response.text("done"))
                 )
               )
        config  = Server.Config.default.binding("127.0.0.1", 0).gracefulShutdownTimeout(5.seconds)
        server <- ReadinessDrain
                    .serve(2.seconds, listening.succeed(_).unit)(draining =>
                      HealthRoutes.routes(draining) ++ ApiRoutes.public(slow)
                    )
                    .provideLayer(ZLayer.succeed(config) >>> Server.live)
                    .fork
        port     <- listening.await
        before   <- send(port, "/health/ready")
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
