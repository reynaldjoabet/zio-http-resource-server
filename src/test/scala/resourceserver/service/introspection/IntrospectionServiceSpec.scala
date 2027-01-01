package resourceserver.service.introspection

import zio.*
import zio.test.*

import resourceserver.client.introspection.IntrospectionClient
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.infra.{CacheMetrics, HttpClient}
import resourceserver.model.{ClientId, HttpsUrl}
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.error.AuthDependency
import resourceserver.model.introspection.{ClientSigningKey, IntrospectionResponse}
import resourceserver.testkit.TestCredentials.{accessToken, clientKey, valueOf}

object IntrospectionServiceSpec extends ZIOSpecDefault {

  val config: IntrospectionConfig = IntrospectionConfig(
    HttpsUrl("https://as.example/introspect"),
    ClientId("api"),
    valueOf(ClientSigningKey.either(clientKey.toJSONString)),
    maxConcurrentWaiters = 200
  )

  private val token  = accessToken("a")
  private val active = IntrospectionResponse(active = true)

  def spec = suite("IntrospectionService")(
    test("asks again after 10 seconds, so a revocation takes effect then") {
      for {
        answer           <- Ref.make(active)
        service          <- IntrospectionService.scoped(_ => answer.get, config)
        _                <- service.introspect(token)
        _                <- answer.set(IntrospectionResponse(active = false))
        _                <- TestClock.adjust(9.seconds)
        _                <- service.introspect(token)
        _                <- TestClock.adjust(2.seconds)
        revocationResult <- service.introspect(token).either
      } yield assertTrue(
        revocationResult == Left(AuthError.InvalidToken(AccessTokenError.Inactive))
      )
    },
    test("an outstanding call survives cache expiry without extending revocation freshness") {
      for {
        started <- Promise.make[Nothing, Unit]
        release <- Promise.make[Nothing, Unit]
        calls   <- Ref.make(0)
        service <- IntrospectionService.scoped(
                     _ => calls.update(_ + 1) *> started.succeed(()) *> release.await.as(active),
                     config
                   )
        first  <- service.introspect(token).fork
        _      <- started.await
        _      <- TestClock.adjust(11.seconds)
        second <- service.introspect(token).fork
        _      <- TestClock.adjust(Duration.Zero)
        _      <- release.succeed(())
        _      <- first.join *> second.join
        shared <- calls.get
        _      <- service.introspect(token)
        next   <- calls.get
      } yield assertTrue(shared == 1, next == 2)
    },
    test("asks for every request when nothing is to be kept") {
      for {
        calls   <- Ref.make(0)
        service <-
          IntrospectionService.scoped(
            _ => calls.update(_ + 1).as(active),
            config
              .copy(cacheTtl =
                resourceserver.model.NonNegativeDuration(0, java.util.concurrent.TimeUnit.SECONDS)
              )
          )
        _     <- ZIO.foreachParDiscard(1 to 5)(_ => service.introspect(token))
        count <- calls.get
      } yield assertTrue(count == 5)
    },
    test("the answer about one token is not used for another") {
      for {
        service <- IntrospectionService.scoped(
                     sent => ZIO.succeed(IntrospectionResponse(active = sent.value == "a")),
                     config
                   )
        _     <- service.introspect(token)
        other <- service.introspect(accessToken("b")).either
      } yield assertTrue(other.isLeft)
    },
    test("many requests at the same moment ask once") {
      for {
        calls   <- Ref.make(0)
        service <- IntrospectionService.scoped(
                     _ => calls.update(_ + 1) *> ZIO.yieldNow.as(active),
                     config
                   )
        _     <- ZIO.foreachParDiscard(1 to 200)(_ => service.introspect(token))
        count <- calls.get
      } yield assertTrue(count == 1)
    },
    test("counts each call as a miss, and the requests that share it as hits") {
      // A label of its own, because the counters are shared by all tests
      ZIO.tagged("test", "introspection lookups") {
        for {
          service <- IntrospectionService.scoped(_ => ZIO.yieldNow.as(active), config)
          _       <- ZIO.foreachParDiscard(1 to 200)(_ => service.introspect(token))
          _       <- TestClock.adjust(11.seconds)
          _       <- service.introspect(token)
          hits    <- CacheMetrics.Introspection.hits.value
          misses  <- CacheMetrics.Introspection.misses.value
        } yield assertTrue(hits.count == 199.0, misses.count == 2.0)
      }
    },
    test("repeated 503s pause fresh checks without discarding unrelated cached answers") {
      for {
        calls   <- Ref.make(0)
        service <- IntrospectionService.scoped(
                     _ =>
                       calls
                         .updateAndGet(_ + 1)
                         .flatMap(n =>
                           if (n == 1 || n > 4) ZIO.succeed(active)
                           else ZIO.fail(IntrospectionClient.Failure.UnexpectedStatus(503))
                         ),
                     config
                   )
        _        <- service.introspect(token)
        other     = accessToken("other")
        failures <- ZIO.foreach(1 to 4)(_ => service.introspect(other, bypassCache = true).either)
        _        <- service.introspect(token)
        before   <- calls.get
        _        <- TestClock.adjust(1.second)
        _        <- service.introspect(other, bypassCache = true)
        after    <- calls.get
      } yield assertTrue(
        failures.forall(_ == Left(AuthError.DependencyUnavailable(AuthDependency.Introspection))),
        before == 4,
        after == 5
      )
    },
    test("a token that always fails does not stop the calls for other tokens") {
      val tokenFailures = List(
        IntrospectionClient.Failure.UnexpectedStatus(500),
        IntrospectionClient.Failure.Malformed("Should be an object"),
        IntrospectionClient.Failure.RequestFailed(HttpClient.Failure.TooLarge)
      )
      ZIO
        .foreach(tokenFailures)(failure =>
          for {
            service <- IntrospectionService.scoped(
                         sent => if (sent.value == "a") ZIO.fail(failure) else ZIO.succeed(active),
                         config
                       )
            _     <- service.introspect(token).either.repeatN(20)
            other <- service.introspect(accessToken("b")).either
          } yield other.isRight
        )
        .map(allowed => assertTrue(allowed.forall(identity)))
    },
    test("a failure is not kept") {
      for {
        answer <-
          Ref.make[Either[IntrospectionClient.Failure, IntrospectionResponse]](
            Left(IntrospectionClient.Failure.TooManyRequests())
          )
        service <- IntrospectionService.scoped(_ => answer.get.absolve, config)
        failed  <- service.introspect(token).either
        _       <- answer.set(Right(active))
        _       <- service.introspect(token)
      } yield assertTrue(
        failed == Left(AuthError.DependencyUnavailable(AuthDependency.Introspection))
      )
    },
    test("a late success cannot cancel another request's Retry-After") {
      for {
        begun   <- Promise.make[Nothing, Unit]
        finish  <- Promise.make[Nothing, Unit]
        service <- IntrospectionService.scoped(
                     sent =>
                       sent.value match {
                         case "a" => begun.succeed(()) *> finish.await.as(active)
                         case "b" =>
                           ZIO.fail(IntrospectionClient.Failure.TooManyRequests(Some(5.seconds)))
                         case _ => ZIO.succeed(active)
                       },
                     config
                   )
        first   <- service.introspect(token).fork
        _       <- begun.await
        _       <- service.introspect(accessToken("b")).either
        _       <- finish.succeed(())
        _       <- first.join
        blocked <- service.introspect(accessToken("c")).either
        _       <- TestClock.adjust(5.seconds)
        resumed <- service.introspect(accessToken("c")).either
      } yield assertTrue(blocked.isLeft, resumed.isRight)
    },
    test("only retains raw answers up to 8 KiB") {
      def callsFor(size: Int) = for {
        calls   <- Ref.make(0)
        answer   = active.withRawClaims(resourceserver.model.RawClaims.of(new Array[Byte](size)))
        service <- IntrospectionService.scoped(_ => calls.update(_ + 1).as(answer), config)
        _       <- service.introspect(token).repeatN(1)
        n       <- calls.get
      } yield n
      for {
        small <- callsFor(8192)
        large <- callsFor(8193)
      } yield assertTrue(small == 1, large == 2)
    },
    test("honors Retry-After on 429 and caps excessive backoff") {
      for {
        calls  <- Ref.make(0)
        answer <- Ref.make[Either[IntrospectionClient.Failure, IntrospectionResponse]](
                    Left(IntrospectionClient.Failure.TooManyRequests(Some(5.seconds)))
                  )
        service <- IntrospectionService.scoped(
                     _ => calls.update(_ + 1) *> answer.get.absolve,
                     config
                   )
        first   <- service.introspect(token).either
        during  <- service.introspect(accessToken("b")).either
        inPause <- calls.get
        _       <- answer.set(Right(active))
        _       <- TestClock.adjust(5.seconds)
        after   <- service.introspect(accessToken("b")).either
        resumed <- calls.get
        // Excessive Retry-After (e.g. 1 hour) is capped at 30 seconds
        _      <- answer.set(Left(IntrospectionClient.Failure.TooManyRequests(Some(1.hour))))
        _      <- service.introspect(accessToken("c")).either
        _      <- answer.set(Right(active))
        _      <- TestClock.adjust(29.seconds)
        capped <- service.introspect(accessToken("d")).either
        _      <- TestClock.adjust(2.seconds)
        done   <- service.introspect(accessToken("d")).either
      } yield assertTrue(
        first == Left(AuthError.DependencyUnavailable(AuthDependency.Introspection)),
        during == Left(AuthError.DependencyUnavailable(AuthDependency.Introspection)),
        inPause == 1,
        after.isRight,
        resumed == 2,
        capped == Left(AuthError.DependencyUnavailable(AuthDependency.Introspection)),
        done.isRight
      )
    },
    test("a client that hangs up does not stop the call for the others") {
      for {
        calls   <- Ref.make(0)
        begun   <- Promise.make[Nothing, Unit]
        finish  <- Promise.make[Nothing, Unit]
        service <- IntrospectionService.scoped(
                     _ => calls.update(_ + 1) *> begun.succeed(()) *> finish.await.as(active),
                     config
                   )
        first      <- service.introspect(token).fork
        _          <- begun.await
        second     <- service.introspect(token).fork
        _          <- first.interrupt
        _          <- finish.succeed(())
        secondExit <- second.await
        count      <- calls.get
      } yield assertTrue(secondExit.isSuccess, count == 1)
    },
    test("many requests that share a failed call all get the failure, and the next one asks again") {
      for {
        calls   <- Ref.make(0)
        finish  <- Promise.make[Nothing, Unit]
        service <- IntrospectionService.scoped(
                     _ =>
                       calls.update(_ + 1) *> finish.await *>
                         ZIO.fail(IntrospectionClient.Failure.TooManyRequests()),
                     config
                   )
        waiting <- ZIO.foreach(1 to 50)(_ => service.introspect(token).either.fork)
        // Wait for every caller to suspend on the shared promise before failing the call.
        _          <- TestClock.adjust(Duration.Zero)
        _          <- finish.succeed(())
        answers    <- ZIO.foreach(waiting)(_.join)
        shared     <- calls.get
        _          <- service.introspect(token).either
        afterwards <- calls.get
      } yield assertTrue(
        answers.forall(_ == Left(AuthError.DependencyUnavailable(AuthDependency.Introspection))),
        shared == 1,
        afterwards == 2
      )
    },
    test("the end of the service ends the call, and those that wait for it") {
      for {
        begun   <- Promise.make[Nothing, Unit]
        scope   <- ZIO.scopeWith(_.fork)
        service <- scope.extend(
                     IntrospectionService.scoped(_ => begun.succeed(()) *> ZIO.never, config)
                   )
        waiting     <- service.introspect(token).fork
        _           <- begun.await
        _           <- scope.close(Exit.unit)
        waitingExit <- waiting.await
      } yield assertTrue(waitingExit.isFailure)
    },
    test("limits how many callers can wait for the authorization server") {
      for {
        startedCount <- Ref.make(0)
        bothStarted  <- Promise.make[Nothing, Unit]
        finish       <- Promise.make[Nothing, Unit]
        service      <- IntrospectionService.scoped(
                     _ =>
                       startedCount
                         .updateAndGet(_ + 1)
                         .flatMap(n => bothStarted.succeed(()).when(n == 2)) *>
                         finish.await.as(active),
                     config.copy(maxConcurrentWaiters = 2)
                   )
        first  <- service.introspect(accessToken("w-1")).fork
        second <- service.introspect(accessToken("w-2")).fork
        _      <- bothStarted.await
        third  <- service.introspect(accessToken("w-3")).either
        _      <- finish.succeed(())
        _      <- first.join *> second.join
      } yield assertTrue(
        third == Left(AuthError.DependencyUnavailable(AuthDependency.Introspection))
      )
    },
    test("a late active answer cannot replace a newer revocation") {
      for {
        started <- Promise.make[Nothing, Unit]
        finish  <- Promise.make[Nothing, Unit]
        service <- IntrospectionService.scoped(
                     _ =>
                       started
                         .succeed(())
                         .flatMap(first =>
                           if (first) finish.await.as(active)
                           else ZIO.succeed(IntrospectionResponse(active = false))
                         ),
                     config
                   )
        early <- service.introspect(token).fork
        _     <- started.await
        fresh <- service.introspect(token, bypassCache = true).either
        _     <- finish.succeed(())
        _     <- early.join
        later <- service.introspect(token).either
      } yield assertTrue(
        fresh == Left(AuthError.InvalidToken(AccessTokenError.Inactive)),
        later == fresh
      )
    },
    test("supports a fresh revocation check that bypasses the introspection cache") {
      for {
        answer  <- Ref.make(active)
        service <- IntrospectionService.scoped(_ => answer.get, config)
        _       <- service.introspect(token)
        _       <- answer.set(IntrospectionResponse(active = false))
        cached  <- service.introspect(token).either
        fresh   <- service.introspect(token, bypassCache = true).either
      } yield assertTrue(
        cached.isRight,
        fresh == Left(AuthError.InvalidToken(AccessTokenError.Inactive))
      )
    }
  ) @@ TestAspect.silentLogging @@ TestAspect.timeout(30.seconds)

}
