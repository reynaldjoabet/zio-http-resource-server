package resourceserver.testkit

import zio.*
import zio.http.Client
import zio.test.*

import com.nimbusds.jose.jwk.JWKSet
import resourceserver.infra.CommonHttpClient
import resourceserver.model.{ByteLimit, PositiveDuration}

object TestAuthorizationServerSpec extends ZIOSpecDefault {

  def spec = suite("TestAuthorizationServer")(
    test("running the same startup effect twice gives independent servers") {
      val start =
        TestAuthorizationServer.start(JWKSet(TestCredentials.serverKey), TestCredentials.clientKey)
      for {
        first  <- start
        second <- start
        _      <- ZIO.succeed(first.setDown(true))
        env    <- CommonHttpClient.verifying(second.trust).build
        client  = CommonHttpClient(
                   env.get[Client],
                   PositiveDuration(5, java.util.concurrent.TimeUnit.SECONDS),
                   ByteLimit(4096)
                 )
        reply <- client.postForm(second.introspectionUri, "")
      } yield assertTrue(reply.status == 401, first.introspections == 0, second.introspections == 1)
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.timeout(30.seconds)

}
