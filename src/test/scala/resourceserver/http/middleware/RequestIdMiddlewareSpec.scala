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
      logOffset <- ZTestLogger.logOutput.map(_.size)
      reply     <-
        ZIO.scoped(
          routes.runZIO(
            ids.foldLeft(Request.get("/"))((request, id) => request.addHeader("X-Request-Id", id))
          )
        )
      logEntries <- ZTestLogger.logOutput.map(_.drop(logOffset))
    } yield (
      reply.headers.get("X-Request-Id").getOrElse(""),
      logEntries.flatMap(_.annotations.get("requestId")).mkString
    )

  def spec = suite("RequestIdMiddleware")(
    test("uses the id of the proxy, in the answer and in the logs") {
      send("proxy-1.a_B").map(requestIds =>
        assertTrue(requestIds == ("proxy-1.a_B", "proxy-1.a_B"))
      )
    },
    test("makes a new one for each request without one, or with several") {
      for {
        (firstId, loggedId)       <- send()
        (secondId, _)             <- send()
        (idForMultipleHeaders, _) <- send("a", "b")
      } yield assertTrue(
        firstId.length == 36,
        loggedId == firstId,
        secondId != firstId,
        idForMultipleHeaders.length == 36
      )
    },
    test("replaces one that could change the logs or fill them") {
      ZIO
        .foreach(List("", "a b", "a\"b", "a\u001bb", "x" * 65))(send(_))
        .map(requestIdsByInput =>
          assertTrue(requestIdsByInput.forall((id, logged) => id.length == 36 && logged == id))
        )
    }
  ) @@ TestAspect.sequential

}
