package resourceserver.http.middleware

import zio.*
import zio.http.{handler, Headers, Method, Request, Response, Routes}
import zio.test.*

import resourceserver.config.RequestIdSource
import resourceserver.http.{ApiRoutes, RequestIds}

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

  private def run(
      source: RequestIdSource,
      request: Request,
      work: IO[Response, Response] = ZIO.succeed(Response.ok)
  ) =
    ZIO.scoped(
      RequestIdMiddleware
        .withRequestId(source, ApiRoutes.public(Routes(Method.GET / "" -> handler(work))))
        .routes
        .runZIO(request)
    )

  def spec = suite("RequestIdMiddleware")(
    test("only uses the correlation id when enabled and the request id is absent") {
      val request  = Request.get("/").addHeader("x-correlation-id", "operation-1")
      val fallback = RequestIdSource.RequestIdOrCorrelationId
      for {
        default   <- run(RequestIdSource.RequestId, request)
        alternate <- run(fallback, request)
        primary   <- run(fallback, request.addHeader("X-Request-ID", "proxy"))
        ignored   <- run(RequestIdSource.Generate, request.addHeader("X-Request-Id", "proxy"))
      } yield assertTrue(
        default.headers.get("X-Request-Id").exists(_.length == 36),
        alternate.headers.get("X-Request-Id").contains("operation-1"),
        primary.headers.get("X-Request-Id").contains("proxy"),
        ignored.headers.get("X-Request-Id").exists(_.length == 36)
      )
    },
    test("replaces ambiguous and invalid ids and leaves traceparent to tracing") {
      val req      = Request.get("/").addHeader("X-Correlation-Id", "fallback")
      val requests = List(
        req.addHeader("X-Request-Id", "bad id"),
        req.addHeader("X-Request-Id", "a").addHeader("x-request-id", "b"),
        req.addHeader("x-correlation-id", "another"),
        Request.get("/").addHeader("X-Correlation-Id", "bad id"),
        Request
          .get("/")
          .addHeader("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
      )
      ZIO
        .foreach(requests)(r => run(RequestIdSource.RequestIdOrCorrelationId, r))
        .map(replies =>
          assertTrue(replies.forall(_.headers.get("X-Request-Id").exists(_.length == 36)))
        )
    },
    test("error responses have exactly one id and restore the caller's annotation") {
      val error = Response.badRequest.addHeader("x-request-id", "stale")
      ZIO.logAnnotate("requestId", "outer") {
        for {
          reply <- run(
                     RequestIdSource.RequestId,
                     Request.get("/").addHeader("X-Request-Id", "inner"),
                     ZIO.fail(error)
                   )
          restored <- RequestIds.current
        } yield assertTrue(
          reply.status.code == 400,
          reply.headers.rawHeaders("X-Request-Id") == Chunk("inner"),
          restored.exists(_.toString == "outer")
        )
      }
    },
    test("child fibers propagate only their own request id to explicitly chosen headers") {
      val headers = Headers("X-Request-Id" -> "old", "X-Test" -> "keep")
      val work    = RequestIds.forDownstream(headers).fork.flatMap(_.join).map { out =>
        Response.ok
          .addHeader("X-Forwarded", out.rawHeaders("X-Request-Id").mkString)
          .addHeader("X-Test", out.get("X-Test").getOrElse(""))
      }
      for {
        matches <- ZIO.foreachPar((1 to 32).toList) { i =>
                     val id = s"request-$i"
                     run(
                       RequestIdSource.RequestId,
                       Request.get("/").addHeader("X-Request-Id", id),
                       work
                     )
                       .map(r =>
                         r.headers.get("X-Forwarded").contains(id) && r.headers
                           .get("X-Test")
                           .contains("keep")
                       )
                   }
        outside   <- RequestIds.current
        unchanged <- RequestIds.forDownstream(headers)
      } yield assertTrue(
        matches.forall(identity),
        outside.isEmpty,
        unchanged.get("X-Request-Id").contains("old")
      )
    },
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
