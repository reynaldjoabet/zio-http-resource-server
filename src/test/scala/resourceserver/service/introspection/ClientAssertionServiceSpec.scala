package resourceserver.service.introspection

import java.security.KeyPairGenerator

import zio.test.*

import resourceserver.model.*
import resourceserver.model.introspection.*
import resourceserver.model.jose.{AudienceMember, JwtType, SignedJwt}
import resourceserver.testkit.TestCredentials.*
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, KeyUse, OctetKeyPair}
import com.nimbusds.jose.jwk.gen.{ECKeyGenerator, RSAKeyGenerator}
import com.nimbusds.jose.util.Base64URL

object ClientAssertionServiceSpec extends ZIOSpecDefault {

  private def service(key: JWK) = ClientAssertionService(
    ClientId("api"),
    valueOf(ClientSigningKey.either(key.toJSONString)),
    Issuer("https://as.example")
  )

  private def privateEd25519(keyId: String): OctetKeyPair = {
    val pair  = KeyPairGenerator.getInstance("Ed25519").generateKeyPair
    val pubX  = pair.getPublic.getEncoded.takeRight(32)
    val privD = pair.getPrivate.getEncoded.takeRight(32)
    OctetKeyPair
      .Builder(Curve.Ed25519, Base64URL.encode(pubX))
      .d(Base64URL.encode(privD))
      .keyID(keyId)
      .build
  }

  def spec = suite("ClientAssertionService")(
    test("signs with ES256, PS256, and Ed25519 keys, for the authorization server and a minute") {
      val edKey = privateEd25519("ed")
      zio.ZIO
        .foreach(List[JWK](serverKey, serverRSAKey, edKey)) { key =>
          for {
            _                    <- TestClock.setTime(now)
            text                 <- service(key).create.map(_.clientAssertion.value)
            message               = SignedJwt.read(text)
            clientAssertionClaims = message.flatMap(_.claims[ClientAssertionClaims].toOption)
          } yield assertTrue(
            message.exists(_.isVerifiedBy(key.toPublicJWK)),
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
    test("supports a custom assertion audience such as the introspection endpoint") {
      val customAudience = AudienceMember("https://as.example/introspect")
      val customService  = ClientAssertionService(
        ClientId("api"),
        valueOf(ClientSigningKey.either(serverKey.toJSONString)),
        customAudience
      )
      for {
        _     <- TestClock.setTime(now)
        text  <- customService.create.map(_.clientAssertion.value)
        claims = SignedJwt.read(text).flatMap(_.claims[ClientAssertionClaims].toOption)
      } yield assertTrue(
        claims.exists(_.aud.members == Set(customAudience))
      )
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
      val weakRsa               = RSAKeyGenerator(1024, true).generate
      val encryptionKey         = ECKey.Builder(serverKey).keyUse(KeyUse.ENCRYPTION).build
      val (_, publicEd)         = ed25519("a")
      assertTrue(
        refused(serverKey.toPublicJWK.toJSONString) == "Should be a private key",
        refused(publicEd.toJSONString) == "Should be a private key",
        refused(encryptionKey.toJSONString) == "Should be a signing key",
        refused(otherCurve.toJSONString).startsWith("Should be an EC key on P-256"),
        refused(weakRsa.toJSONString).startsWith("Should be an EC key on P-256"),
        refused("secret") == "Should be a JWK",
        valueOf(ClientSigningKey.either(serverKey.toJSONString)).toString ==
          "ClientSigningKey([redacted])"
      )
    }
  )

}
