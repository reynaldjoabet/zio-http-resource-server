package resourceserver.http.health

import zio.http.{handler, Method, Response, Routes, Status}
import zio.UIO

import resourceserver.http.ApiRoutes

/**
  * For the load balancer and the orchestrator.
  *
  * Being ready does not depend on the database or the authorization server: when one of them fails,
  * it fails for every server, and taking them all away would only hide the reason.
  *
  * Without a token, because the orchestrator has none. The gateway hides them from outside.
  */
object HealthRoutes {

  def routes(draining: UIO[Boolean]): ApiRoutes = ApiRoutes.public(
    Routes(
      Method.GET / "health" / "live"  -> handler(Response.ok),
      Method.GET / "health" / "ready" -> handler(
        draining.map(if (_) Response.status(Status.ServiceUnavailable) else Response.ok)
      )
    )
  )

}
