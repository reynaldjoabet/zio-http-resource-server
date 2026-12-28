package resourceserver.http.health

import zio.*
import zio.http.{handler, Method, Response, Routes, Server}
import zio.http.netty.NettyConfig
import zio.test.*

import resourceserver.http.ApiRoutes
import resourceserver.model.Port
import resourceserver.testkit.TestHttpClient.send

object ReadinessDrainSpec extends ZIOSpecDefault {

  /**
    * Stops a server while it works on a request, and says whether the answer still arrived.
    */
  private val answersWhileStopping: Task[Boolean] = for {
    begun     <- Promise.make[Nothing, Unit]
    listening <- Promise.make[Nothing, Port]
    work      <- Random.nextIntBetween(15, 45)
    slow       = Routes(
             Method.GET / "slow" -> handler(
               begun.succeed(()) *> ZIO.sleep(work.millis).as(Response.text("done"))
             )
           )
    config  = Server.Config.default.binding("127.0.0.1", 0).gracefulShutdownTimeout(5.seconds)
    server <- ReadinessDrain
                .serve(1.milli, listening.succeed(_).unit)(_ => ApiRoutes.public(slow))
                .provideLayer(
                  (ZLayer.succeed(config) ++
                    ZLayer.succeed(NettyConfig.defaultWithFastShutdown.maxThreads(2))) >>>
                    Server.customized
                )
                .forkDaemon
    port   <- listening.await
    answer <- send(port, "/slow").either.fork
    _      <- begun.await
    _      <- server.interrupt
    reply  <- answer.join
  } yield reply.exists(_.body == "done")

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
    },
    test("sends every answer that is finished just as the server stops") {
      ZIO
        .foreachPar(1 to 600)(_ => answersWhileStopping)
        .withParallelism(24)
        .map(answered => assertTrue(answered.count(!_) == 0))
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.withLiveRandom @@ TestAspect.silentLogging @@ TestAspect
    .timeout(30.seconds)

}
