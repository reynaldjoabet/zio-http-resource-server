package resourceserver.http.middleware

import zio.*
import zio.http.{handler, Method, Request, Response, Routes}
import zio.test.*

import resourceserver.http.ApiRoutes

object RequestIdMiddlewareSpec extends ZIOSpecDefault {

  private val routes = RequestIdMiddleware
    .withRequestId(
      ApiRoutes.public(Routes(Method.GET / "" -> handler(ZIO.logInfo("Working").as(Response.ok))))
    )
    .routes

  /**
    * The id in the answer, and the one in the line that was logged.
    */
  private def send(ids: String*) =
    for {
      before <- ZTestLogger.logOutput.map(_.size)
      reply  <-
        ZIO.scoped(
          routes.runZIO(
            ids.foldLeft(Request.get("/"))((request, id) => request.addHeader("X-Request-Id", id))
          )
        )
      logged <- ZTestLogger.logOutput.map(_.drop(before))
    } yield (
      reply.headers.get("X-Request-Id").getOrElse(""),
      logged.flatMap(_.annotations.get("requestId")).mkString
    )

  def spec = suite("RequestIdMiddleware")(
    test("uses the id of the proxy, in the answer and in the logs") {
      send("proxy-1.a_B").map(found => assertTrue(found == ("proxy-1.a_B", "proxy-1.a_B")))
    },
    test("makes a new one for each request without one, or with several") {
      for {
        (first, logged) <- send()
        (second, _)     <- send()
        (several, _)    <- send("a", "b")
      } yield assertTrue(
        first.length == 36,
        logged == first,
        second != first,
        several.length == 36
      )
    },
    test("replaces one that could change the logs or fill them") {
      ZIO
        .foreach(List("", "a b", "a\"b", "a\u001bb", "x" * 65))(send(_))
        .map(found => assertTrue(found.forall((id, logged) => id.length == 36 && logged == id)))
    }
  ) @@ TestAspect.sequential

}
