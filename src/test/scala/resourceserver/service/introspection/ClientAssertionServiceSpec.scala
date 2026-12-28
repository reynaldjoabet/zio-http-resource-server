package resourceserver.service.introspection

import zio.test.*

import resourceserver.model.*
import resourceserver.model.introspection.*
import resourceserver.model.jose.{AudienceMember, JwtType, SignedJwt}
import resourceserver.testkit.TestCredentials.*
import com.nimbusds.jose.jwk.{Curve, JWK}
import com.nimbusds.jose.jwk.gen.ECKeyGenerator

object ClientAssertionServiceSpec extends ZIOSpecDefault {

  private def service(key: JWK) = ClientAssertionService(
    ClientId("api"),
    valueOf(ClientSigningKey.either(key.toJSONString)),
    Issuer("https://as.example")
  )

  def spec = suite("ClientAssertionService")(
    test("signs with either kind of key, for the authorization server only and for a minute") {
      zio.ZIO
        .foreach(List[JWK](serverKey, serverRsaKey)) { key =>
          for {
            _                    <- TestClock.setTime(now)
            text                 <- service(key).create.map(_.clientAssertion.value)
            message               = SignedJwt.read(text)
            clientAssertionClaims = message.flatMap(_.claims[ClientAssertionClaims].toOption)
          } yield assertTrue(
            message.exists(_.isSignedBy(key.toPublicJWK)),
            message.exists(_.hasType(JwtType.ClientAuthentication)),
            message.flatMap(_.keyId).contains(key.getKeyID.nn),
            clientAssertionClaims.exists(foundClientAssertionClaims =>
              foundClientAssertionClaims.iss == "api" && foundClientAssertionClaims.sub == "api" &&
                foundClientAssertionClaims.aud.members == Set(
                  AudienceMember("https://as.example")
                ) &&
                foundClientAssertionClaims.exp.getEpochSecond == now.getEpochSecond + 60
            )
          )
        }
        .map(_.reduce(_ && _))
    },
    test("never makes the same one twice") {
      service(serverKey).create
        .map(_.clientAssertion.value)
        .replicateZIO(20)
        .map(all => assertTrue(all.toSet.size == 20))
    },
    test("refuses keys that cannot be used, without printing them") {
      def refused(text: String) = ClientSigningKey.either(text).left.getOrElse("accepted")
      val otherCurve            = ECKeyGenerator(Curve.P_384).generate
      val (_, ed)               = ed25519("a")
      assertTrue(
        refused(serverKey.toPublicJWK.toJSONString) == "Should be a private key",
        refused(otherCurve.toJSONString).startsWith("Should be an EC key on P-256"),
        refused(ed.toJSONString).startsWith("Should be"),
        refused("secret") == "Should be a JWK",
        valueOf(ClientSigningKey.either(serverKey.toJSONString)).toString ==
          "ClientSigningKey([redacted])"
      )
    }
  )

}
