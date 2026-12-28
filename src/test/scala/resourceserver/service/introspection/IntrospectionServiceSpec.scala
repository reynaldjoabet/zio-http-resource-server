package resourceserver.service.introspection

import zio.*
import zio.test.*

import resourceserver.client.introspection.IntrospectionClient
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.model.{ClientId, HttpsUrl}
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.introspection.{ClientSigningKey, IntrospectionResponse}
import resourceserver.testkit.TestCredentials.{accessToken, clientKey, valueOf}

object IntrospectionServiceSpec extends ZIOSpecDefault {

  val config: IntrospectionConfig = IntrospectionConfig(
    HttpsUrl("https://as.example/introspect"),
    ClientId("api"),
    valueOf(ClientSigningKey.either(clientKey.toJSONString))
  )

  private val token  = accessToken("a")
  private val active = IntrospectionResponse(active = true)

  def spec = suite("IntrospectionService")(
    test("asks again after 10 seconds, so a revocation takes effect then") {
      for {
        answer  <- Ref.make(active)
        service <- IntrospectionService.scoped(_ => answer.get, config)
        _       <- service.check(token)
        _       <- answer.set(IntrospectionResponse(active = false))
        _       <- TestClock.adjust(9.seconds)
        _       <- service.check(token)
        _       <- TestClock.adjust(2.seconds)
        found   <- service.check(token).either
      } yield assertTrue(found == Left(AuthError.InvalidToken(AccessTokenError.Revoked)))
    },
    test("asks for every request when nothing is to be kept") {
      for {
        calls   <- Ref.make(0)
        service <-
          IntrospectionService.scoped(
            _ => calls.update(_ + 1).as(active),
            config
              .copy(cacheTime =
                resourceserver.model.PositiveDuration(0, java.util.concurrent.TimeUnit.SECONDS)
              )
          )
        _     <- service.check(token).repeatN(4)
        count <- calls.get
      } yield assertTrue(count == 5)
    },
    test("the answer about one token is not used for another") {
      for {
        service <- IntrospectionService.scoped(
                     sent => ZIO.succeed(IntrospectionResponse(active = sent.value == "a")),
                     config
                   )
        _     <- service.check(token)
        other <- service.check(accessToken("b")).either
      } yield assertTrue(other.isLeft)
    },
    test("many requests at the same moment ask once") {
      for {
        calls   <- Ref.make(0)
        service <- IntrospectionService.scoped(
                     _ => calls.update(_ + 1) *> ZIO.yieldNow.as(active),
                     config
                   )
        _     <- ZIO.foreachParDiscard(1 to 200)(_ => service.check(token))
        count <- calls.get
      } yield assertTrue(count == 1)
    },
    test("a failure is not kept") {
      for {
        answer <-
          Ref.make[Either[IntrospectionClient.Failure, IntrospectionResponse]](
            Left(IntrospectionClient.Failure.TooManyRequests)
          )
        service <- IntrospectionService.scoped(_ => answer.get.absolve, config)
        failed  <- service.check(token).either
        _       <- answer.set(Right(active))
        _       <- service.check(token)
      } yield assertTrue(failed == Left(AuthError.Unavailable("introspection")))
    },
    test("a client that hangs up does not stop the call for the others") {
      for {
        begun   <- Promise.make[Nothing, Unit]
        finish  <- Promise.make[Nothing, Unit]
        service <- IntrospectionService.scoped(
                     _ => begun.succeed(()) *> finish.await.as(active),
                     config
                   )
        first  <- service.check(token).fork
        _      <- begun.await
        second <- service.check(token).fork
        _      <- first.interrupt
        _      <- finish.succeed(())
        found  <- second.await
      } yield assertTrue(found.isSuccess)
    }
  ) @@ TestAspect.silentLogging @@ TestAspect.timeout(30.seconds)

}
