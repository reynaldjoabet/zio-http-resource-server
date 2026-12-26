package resourceserver.http.health

import zio.*
import zio.http.{Response, Routes, Server}

import resourceserver.infra.LogContext

/**
  * Stops a server without refusing requests. A load balancer goes on sending them until its next
  * check, so at first the server only says that it is not ready.
  */
object ReadinessDrain {

  /**
    * Serves until it is interrupted. From then on `draining` is true, and everything is still
    * answered for `delay`. Provide the [[Server]] outside of this effect, so that it closes after
    * it.
    */
  def serve(delay: Duration)(routes: UIO[Boolean] => Routes[Any, Response]): URIO[Server, Nothing] =
    Ref.make(false).flatMap { draining =>
      Server
        .serve(routes(draining.get))
        .onInterrupt(
          draining.set(true) *>
            (ZIO.logInfo("Shutdown requested, not ready any more but still answering") @@
              LogContext.kv("delay" -> delay.render)) *>
            ZIO.sleep(delay)
        )
    }

}
