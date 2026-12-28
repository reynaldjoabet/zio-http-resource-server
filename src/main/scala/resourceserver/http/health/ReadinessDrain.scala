package resourceserver.http.health

import zio.*
import zio.http.Server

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
        _    <- Server.install(routes(draining.get).routes).catchAllDefect(ZIO.fail(_))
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

}
