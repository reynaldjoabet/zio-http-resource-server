package resourceserver.http.middleware

import zio.*
import zio.http.{handler, Method, Request, Response, Routes, Status, URL}
import zio.test.*

import resourceserver.http.ApiRoutes
import resourceserver.model.ConcurrentRequestLimit

object ConcurrencyLimitMiddlewareSpec extends ZIOSpecDefault {

  private val request = Request.get(URL.root)

  /**
    * The answers of a server with one place, whose work is this.
    */
  private def server(work: IO[Response, Response]) =
    ConcurrencyLimitMiddleware
      .make(ConcurrentRequestLimit(1))
      .map(concurrencyLimitMiddleware =>
        ServerLimitsMiddleware
          .withLimits(
            ApiRoutes.public(Routes(Method.GET / "" -> handler(work))),
            concurrencyLimitMiddleware
          )
          .routes
      )
      .map(routes => ZIO.scoped(routes.runZIO(request)).map(_.status.code))

  /**
    * The first request ends like this, and the second should be answered.
    */
  private def givesBack(name: String, first: IO[Response, Response], status: Int) =
    test(s"gives the place back after $name") {
      for {
        count <- Ref.make(0)
        send  <-
          server(
            count.updateAndGet(_ + 1).flatMap(n => if (n == 1) first else ZIO.succeed(Response.ok))
          )
        failed <- send
        next   <- send
      } yield assertTrue(failed == status, next == 200)
    }

  def spec = suite("ConcurrencyLimitMiddleware")(
    test("only the selected method gets a longer deadline after composition") {
      val work = ZIO.sleep(12.seconds).as(Response.ok)
      val slow =
        ApiRoutes.public(Routes(Method.GET / "" -> handler(work))).withRequestTimeout(15.seconds)
      val ordinary = ApiRoutes.public(Routes(Method.DELETE / "" -> handler(work)))
      for {
        limiter <- ConcurrencyLimitMiddleware.make(ConcurrentRequestLimit(2))
        // Changing the answers must not lose the deadline
        changed = (slow ++ ordinary).mapResponses(response =>
                    ZIO.succeed(response.addHeader("X-Changed", "yes"))
                  )
        routes    = ServerLimitsMiddleware.withLimits(changed, limiter).routes
        first    <- ZIO.scoped(routes.runZIO(request)).fork
        second   <- ZIO.scoped(routes.runZIO(request.copy(method = Method.DELETE))).fork
        _        <- TestClock.adjust(12.seconds)
        extended <- first.join
        normal   <- second.join
      } yield assertTrue(
        extended.status.code == 200,
        extended.headers.get("X-Changed").contains("yes"),
        normal.status.code == 503
      )
    },
    test("refuses one request too many at once, and says when to come back") {
      for {
        concurrencyLimitMiddleware <- ConcurrencyLimitMiddleware.make(ConcurrentRequestLimit(2))
        begun                      <- Queue.bounded[Unit](2)
        finish                     <- Promise.make[Nothing, Unit]
        routes                      = ServerLimitsMiddleware
                   .withLimits(
                     ApiRoutes.public(
                       Routes(
                         Method.GET / "" -> handler(begun.offer(()) *> finish.await.as(Response.ok))
                       )
                     ),
                     concurrencyLimitMiddleware,
                     ApiRoutes.public(Routes(Method.GET / "cheap" -> handler(Response.ok)))
                   )
                   .routes
        send     = ZIO.scoped(routes.runZIO(request))
        waiting <- ZIO.foreach(1 to 2)(_ => send.fork)
        _       <- begun.take.repeatN(1)
        refused <- send
        cheap   <- ZIO.scoped(routes.runZIO(Request.get("/cheap")))
        unknown <- ZIO.scoped(routes.runZIO(Request.get("/unknown")))
        _       <- finish.succeed(())
        done    <- ZIO.foreach(waiting)(_.join)
      } yield assertTrue(
        refused.status.code == 503,
        refused.headers.get("Retry-After").contains("1"),
        cheap.status.code == 200,
        unknown.status.code == 404,
        done.forall(_.status.code == 200)
      )
    },
    givesBack("a success", ZIO.succeed(Response.ok), 200),
    givesBack("a failure", ZIO.fail(Response.status(Status.Conflict)), 409),
    givesBack("a crash", ZIO.die(IllegalStateException("secret")), 500),
    test("gives the place back when the client hangs up") {
      for {
        begun <- Promise.make[Nothing, Unit]
        send  <-
          server(
            begun.succeed(()).flatMap(first => if (first) ZIO.never else ZIO.succeed(Response.ok))
          )
        first <- send.fork
        _     <- begun.await
        _     <- first.interrupt
        // The work ends a moment after the client's request
        _    <- TestClock.adjust(Duration.Zero)
        next <- send
      } yield assertTrue(next == 200)
    },
    test("timeout responds while cleanup still holds the permit") {
      for {
        begun  <- Promise.make[Nothing, Unit]
        finish <- Promise.make[Nothing, Unit]
        send   <- server(
                  begun
                    .succeed(())
                    .flatMap(first =>
                      if (first) ZIO.never.ensuring(finish.await) else ZIO.succeed(Response.ok)
                    )
                )
        first  <- send.fork
        _      <- begun.await
        _      <- TestClock.adjust(11.seconds)
        ended  <- first.poll
        busy   <- send
        _      <- finish.succeed(())
        status <- first.join
        _      <- TestClock.adjust(Duration.Zero)
        next   <- send
      } yield assertTrue(ended.isDefined, status == 503, busy == 503, next == 200)
    },
    test("ends a request that takes too long, and gives its place back") {
      for {
        begun <- Promise.make[Nothing, Unit]
        send  <-
          server(
            begun.succeed(()).flatMap(first => if (first) ZIO.never else ZIO.succeed(Response.ok))
          )
        first <- send.fork
        _     <- begun.await
        _     <- TestClock.adjust(11.seconds)
        ended <- first.join
        _     <- TestClock.adjust(Duration.Zero)
        next  <- send
      } yield assertTrue(ended == 503, next == 200)
    },
    test("an answer about a crash does not say what happened") {
      for {
        concurrencyLimitMiddleware <- ConcurrencyLimitMiddleware.make(ConcurrentRequestLimit(1))
        routes                      = ServerLimitsMiddleware
                   .withLimits(
                     ApiRoutes.public(
                       Routes(Method.GET / "" -> handler(ZIO.die(IllegalStateException("secret"))))
                     ),
                     concurrencyLimitMiddleware
                   )
                   .routes
        body <- ZIO.scoped(routes.runZIO(request).flatMap(_.body.asString))
      } yield assertTrue(body.contains("internal_error"), !body.contains("secret"))
    },
    test("still answers 500 when a defect accompanies interruption") {
      for {
        concurrencyLimitMiddleware <- ConcurrencyLimitMiddleware.make(ConcurrentRequestLimit(1))
        routes                      = ServerLimitsMiddleware
                   .withLimits(
                     ApiRoutes.public(
                       Routes(
                         Method.GET / "" -> handler(
                           ZIO.refailCause(
                             Cause.die(IllegalStateException("secret")) && Cause.interrupt(
                               FiberId.None
                             )
                           )
                         )
                       )
                     ),
                     concurrencyLimitMiddleware
                   )
                   .routes
        response <- ZIO.scoped(routes.runZIO(request))
        body     <- response.body.asString
      } yield assertTrue(
        response.status.code == 500,
        body.contains("internal_error"),
        !body.contains("secret")
      )
    }
  ) @@ TestAspect.silentLogging @@ TestAspect.timeout(30.seconds)

}
