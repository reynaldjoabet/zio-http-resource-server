package resourceserver.http.health

import zio.*
import zio.http.{handler, Method, Response, Routes, Server}
import zio.http.netty.NettyConfig
import zio.test.*

import resourceserver.http.ApiRoutes
import resourceserver.model.Port
import resourceserver.testkit.TestHttpClient.{send, Reply}

object ReadinessDrainSpec extends ZIOSpecDefault {

  /**
    * Stops a server while it works on a request, and says whether the answer still arrived.
    */
  private val answersWhileStopping: Task[Boolean] = for {
    requestStarted     <- Promise.make[Nothing, Unit]
    portReady          <- Promise.make[Nothing, Port]
    handlerDelayMillis <- Random.nextIntBetween(15, 45)
    slow                = Routes(
             Method.GET / "slow" -> handler(
               requestStarted
                 .succeed(()) *> ZIO.sleep(handlerDelayMillis.millis).as(Response.text("done"))
             )
           )
    config       = Server.Config.default.binding("127.0.0.1", 0).gracefulShutdownTimeout(5.seconds)
    serverFiber <- ReadinessDrain
                     .serve(1.milli, portReady.succeed(_).unit)(_ => ApiRoutes.public(slow))
                     .provideLayer(
                       (ZLayer.succeed(config) ++
                         ZLayer.succeed(NettyConfig.defaultWithFastShutdown.maxThreads(2))) >>>
                         Server.customized
                     )
                     .forkDaemon
    port         <- portReady.await
    requestFiber <- send(port, "/slow").either.fork
    _            <- requestStarted.await
    _            <- serverFiber.interrupt
    reply        <- requestFiber.join
  } yield reply.exists(_.body == "done")

  def spec = suite("ReadinessDrain")(
    test("while it drains it is alive but not ready, finishes what was started, and then stops") {
      for {
        requestStarted <- Promise.make[Nothing, Unit]
        portReady      <- Promise.make[Nothing, Port]
        slow            = Routes(
                 Method.GET / "slow" -> handler(
                   requestStarted.succeed(()) *> ZIO.sleep(3.seconds).as(Response.text("done"))
                 )
               )
        config       = Server.Config.default.binding("127.0.0.1", 0).gracefulShutdownTimeout(5.seconds)
        serverFiber <- ReadinessDrain
                         .serve(2.seconds, portReady.succeed(_).unit)(draining =>
                           HealthRoutes.routes(draining) ++ ApiRoutes.public(slow)
                         )
                         .provideLayer(ZLayer.succeed(config) >>> Server.live)
                         .fork
        port              <- portReady.await
        initialReadiness  <- send(port, "/health/ready")
        requestFiber      <- send(port, "/slow").fork
        _                 <- requestStarted.await
        shutdownFiber     <- serverFiber.interrupt.fork
        drainingReadiness <-
          send(port, "/health/ready")
            .repeat(Schedule.recurUntil[Reply](_.status == 503).addDelay(_ => 10.millis))
            .timeout(1.second)
        livenessReply      <- send(port, "/health/live")
        slowReply          <- requestFiber.join
        _                  <- shutdownFiber.join
        postShutdownResult <- send(port, "/health/live").either
      } yield assertTrue(
        initialReadiness.status == 200,
        drainingReadiness.isDefined,
        livenessReply.status == 200,
        slowReply.body == "done",
        postShutdownResult.isLeft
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
