package resourceserver.http.health

import zio.*
import zio.http.{Handler, Request, Response, Routes, Server}

import resourceserver.http.ApiRoutes
import resourceserver.infra.LogContext
import resourceserver.model.Port

/**
  * Stops a server without refusing requests. A load balancer goes on sending them until its next
  * check, so at first the server only says that it is not ready.
  */
object ReadinessDrain {

  /**
    * Serves until it is interrupted, and fails when it cannot listen. From then on `draining` is
    * true, and everything is still answered for `delay`. Provide the [[Server]] outside of this
    * effect, so that it closes after it.
    *
    * @param onListening
    *   gets the port once requests are answered: the one that the system chose, if the setting is 0
    */
  def serve(delay: Duration, onListening: Port => UIO[Unit] = _ => ZIO.unit)(
      routes: UIO[Boolean] => ApiRoutes
  ): ZIO[Server, Throwable, Nothing] =
    Ref.make(false).flatMap { draining =>
      val listen = for {
        // zio-http dies when the port is taken. As a failure, the log says which server it was
        _ <- Server
               .install(withTimeToSend(routes(draining.get).routes, draining.get))
               .catchAllDefect(ZIO.fail(_))
        port <- ZIO.serviceWithZIO[Server](_.port).map(Port.assume(_))
        _    <- ZIO.logInfo("Server listening") @@ LogContext.details("port" -> port)
        _    <- onListening(port)
      } yield ()
      (listen *> ZIO.never).onInterrupt(
        draining.set(true) *>
          (ZIO.logInfo("Shutdown requested, not ready any more but still answering") @@
            LogContext.details("delay" -> delay.render)) *>
          ZIO.sleep(delay)
      )
    }

  private val TimeToSend: Duration = 200.millis

  /**
    * zio-http (3.12.1) counts a request as finished once its answer is queued, and Netty closes the
    * connections before it sends what is queued. So the last answers could get lost when the server
    * stops. The scope of a request closes between the two: waiting there leaves time to send.
    */
  private def withTimeToSend(
      routes: Routes[Any, Response],
      draining: UIO[Boolean]
  ): Routes[Any, Response] =
    routes.transform(handler =>
      Handler.scoped[Any](
        Handler.fromFunctionZIO[Request](request =>
          ZIO.addFinalizer(ZIO.sleep(TimeToSend).whenZIO(draining)) *> handler(request)
        )
      )
    )

}
