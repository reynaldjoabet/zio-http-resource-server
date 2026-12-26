package resourceserver.http.health

import zio.http.{handler, Method, Response, Routes, Status}
import zio.UIO

/**
  * For the load balancer and the orchestrator.
  *
  * Being ready does not depend on the database or the authorization server: when one of them fails,
  * it fails for every server, and taking them all away would only hide the reason.
  */
object HealthRoutes {

  def routes(draining: UIO[Boolean]): Routes[Any, Response] = Routes(
    Method.GET / "health" / "live"  -> handler(Response.ok),
    Method.GET / "health" / "ready" -> handler(
      draining.map(if (_) Response.status(Status.ServiceUnavailable) else Response.ok)
    )
  )

}
