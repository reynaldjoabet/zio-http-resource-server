package resourceserver

import zio.*
import zio.test.*

import com.nimbusds.jose.jwk.gen.{ECKeyGenerator, RSAKeyGenerator}
import com.nimbusds.jose.jwk.Curve
import resourceserver.testkit.{TestHttpClient, TestResourceServer}
import resourceserver.testkit.TestCredentials.*
import resourceserver.testkit.TestHttpClient.Reply

/**
  * The server under the FAPI 2.0 attacker model
  * (https://openid.net/specs/fapi-2_0-attacker-model.html). Each test is one attack that a resource
  * server must refuse, grouped by the attacker that can mount it. The checks that a valid request
  * passes, and the attacks already in [[ResourceServerSpec]] (a bound token sent as Bearer, two
  * Authorization headers, two proofs, no proof, a proof for the address behind the proxy, an
  * expired token, a token without the scope, a revoked token, oversized input), are not repeated
  * here.
  *
  * The server is started once and shared: every attack sends an independent forged request, so no
  * attack changes what another sees. A proof carries a random `jti`, so the few that must succeed
  * are never refused for reuse.
  */
object ResourceServerAttackSpec extends ZIOSpecDefault {

  // kid "server" is the honest signing key; this is a different key with the same kid
  private val attackerKey = ECKeyGenerator(Curve.P_256).keyID("server").generate
  // a key whose kid the authorization server never published
  private val strangerKey = ECKeyGenerator(Curve.P_256).keyID("stranger").generate
  private val attackerRsa = RSAKeyGenerator(2048).keyID("server").generate

  private val noSignature: Sign = _ => Array.emptyByteArray
  // how to sign with an Ed25519 key, whose public key the authorization server never published
  private val edSignature: Sign = ed25519("server")._1

  private def challenge(reply: Reply): String = reply.headers.getOrElse("www-authenticate", "")

  /**
    * Asserts the attack is refused with the given status and OAuth error code, the fixed body, and
    * `Cache-Control: no-store` so that no answer is kept.
    */
  private def refuses(name: String, status: Int, error: String)(
      send: TestResourceServer => Task[Reply]
  ) =
    test(name) {
      for {
        client <- ZIO.service[TestResourceServer]
        reply  <- send(client)
      } yield assertTrue(
        reply.status == status,
        challenge(reply).contains(s"error=\"$error\""),
        reply.body.contains(s"\"error\":\"$error\""),
        reply.headers.get("cache-control").contains("no-store")
      )
    }

  /**
    * Sends a forged access token. The token is checked before the proof, so a plain proof is
    * enough: the request never reaches it.
    */
  private def forgedToken(
      header: Map[String, String] => Map[String, String] = identity,
      claims: Map[String, String] => Map[String, String] = identity,
      sign: Sign = with256(serverKey)
  ): TestResourceServer => Task[Reply] = client =>
    for {
      token <- client.newToken(claims = claims, header = header, sign = sign)
      proof <- client.newProof(token, None)
      reply <- client.get(token, proof)
    } yield reply

  /**
    * Sends a valid token with a forged proof. Every forgery here is caught before the nonce is
    * looked at, so the proof needs none.
    */
  private def forgedProof(
      claims: Map[String, String] => Map[String, String] = identity,
      header: Map[String, String] => Map[String, String] = identity,
      sign: Sign = with256(clientKey)
  ): TestResourceServer => Task[Reply] = client =>
    for {
      token <- client.newToken()
      proof <- client.newProof(token, None, claims = claims, header = header, sign = sign)
      reply <- client.get(token, proof)
    } yield reply

  def spec = suite("ResourceServer under the FAPI 2.0 attacker model")(
    suite("A1a - an attacker running its own authorization server (forged tokens)")(
      refuses("the algorithm none", 401, "invalid_token")(
        forgedToken(header = _.updated("alg", "\"none\""), sign = noSignature)
      ),
      refuses("a token re-signed with another key under the honest kid", 401, "invalid_token")(
        forgedToken(sign = with256(attackerKey))
      ),
      refuses("a self-signed token with a kid we never published", 401, "invalid_token")(
        forgedToken(header = _.updated("kid", "\"stranger\""), sign = with256(strangerKey))
      ),
      refuses("a token that carries its own key in the header", 401, "invalid_token")(
        forgedToken(
          header = _.updated("jwk", attackerKey.toPublicJWK.toJSONString),
          sign = with256(attackerKey)
        )
      ),
      refuses("a token with a jku to the attacker's keys", 401, "invalid_token")(
        forgedToken(
          header = _.updated("jku", "\"https://evil.example/jwks\""),
          sign = with256(attackerKey)
        )
      ),
      refuses("algorithm confusion: HS256 with a shared secret", 401, "invalid_token")(
        forgedToken(
          header = _.updated("alg", "\"HS256\""),
          sign = withSecret("confusion".repeat(4).getBytes)
        )
      ),
      refuses("RS256, which FAPI 2.0 does not allow", 401, "invalid_token")(
        forgedToken(header = _.updated("alg", "\"RS256\""), sign = withRs256(attackerRsa))
      ),
      refuses("a crit header, naming an extension we must understand", 401, "invalid_token")(
        forgedToken(header = _ ++ Map("crit" -> "[\"x\"]", "x" -> "1"), sign = with256(attackerKey))
      ),
      refuses("the wrong typ on an access token", 401, "invalid_token")(
        forgedToken(header = _.updated("typ", "\"JWT\""))
      ),
      refuses("a token for another audience", 401, "invalid_token")(
        forgedToken(claims = _.updated("aud", "\"https://other.example\""))
      ),
      refuses("a token from another issuer", 401, "invalid_token")(
        forgedToken(claims = _.updated("iss", "\"https://evil.example\""))
      ),
      refuses("an aud array that does not name us", 401, "invalid_token")(
        forgedToken(claims = _.updated("aud", "[\"https://other.example\",\"https://x.example\"]"))
      ),
      refuses("an Ed25519-signed token under a kid that is an EC key", 401, "invalid_token")(
        forgedToken(header = _.updated("alg", "\"EdDSA\""), sign = edSignature)
      ),
      refuses("a token that is not yet valid (nbf)", 401, "invalid_token")(client =>
        Clock.instant.flatMap(now =>
          forgedToken(claims = _.updated("nbf", (now.getEpochSecond + 600).toString))(client)
        )
      ),
      refuses("a token issued in the future (iat)", 401, "invalid_token")(client =>
        Clock.instant.flatMap(now =>
          forgedToken(claims = _.updated("iat", (now.getEpochSecond + 600).toString))(client)
        )
      ),
      refuses("a token that is not a JWT", 401, "invalid_token")(client =>
        client.newProof("not.a.jwt", None).flatMap(client.get("not.a.jwt", _))
      )
    ),
    suite("A2 / A7 - DPoP: a leaked or tampered proof")(
      refuses(
        "a proof signed by the attacker but advertising the victim's key",
        401,
        "invalid_dpop_proof"
      )(
        forgedProof(sign = with256(attackerKey))
      ),
      refuses("a proof bound to the attacker's own key", 401, "invalid_token")(
        forgedProof(
          header = _.updated("jwk", attackerKey.toPublicJWK.toJSONString),
          sign = with256(attackerKey)
        )
      ),
      refuses("a proof without ath", 401, "invalid_dpop_proof")(forgedProof(claims = _ - "ath")),
      refuses("a proof with the wrong ath", 401, "invalid_dpop_proof")(
        forgedProof(claims = _.updated("ath", "\"" + "A" * 43 + "\""))
      ),
      refuses("a proof that carries the private key", 401, "invalid_dpop_proof")(
        forgedProof(header = _.updated("jwk", clientKey.toJSONString))
      ),
      refuses("a proof with no key", 401, "invalid_dpop_proof")(forgedProof(header = _ - "jwk")),
      refuses("a proof with the wrong typ", 401, "invalid_dpop_proof")(
        forgedProof(header = _.updated("typ", "\"JWT\""))
      ),
      refuses("a proof whose algorithm FAPI 2.0 does not allow", 401, "invalid_dpop_proof")(
        forgedProof(header = _.updated("alg", "\"RS256\""))
      ),
      refuses("a proof made in the future", 401, "invalid_dpop_proof")(client =>
        Clock.instant.flatMap(now =>
          forgedProof(claims = _.updated("iat", (now.getEpochSecond + 600).toString))(client)
        )
      ),
      refuses("a proof that is too old", 401, "invalid_dpop_proof")(client =>
        Clock.instant.flatMap(now =>
          forgedProof(claims = _.updated("iat", (now.getEpochSecond - 600).toString))(client)
        )
      ),
      refuses("a proof made for another method", 401, "invalid_dpop_proof")(
        forgedProof(claims = _.updated("htm", "\"POST\""))
      ),
      refuses("a proof for another host", 401, "invalid_dpop_proof")(
        forgedProof(claims = _.updated("htu", "\"https://evil.example/v1/me\""))
      ),
      refuses("a proof whose htu has a userinfo part", 401, "invalid_dpop_proof")(
        forgedProof(claims = _.updated("htu", "\"https://a@api.example/v1/me\""))
      ),
      refuses("a crit header on the proof", 401, "invalid_dpop_proof")(
        forgedProof(header = _ ++ Map("crit" -> "[\"x\"]", "x" -> "1"))
      ),
      refuses("a proof that is not a JWT", 401, "invalid_dpop_proof")(client =>
        client.newToken().flatMap(token => client.get(token, "not-a-jwt"))
      ),
      refuses("a nonce that is not ours", 401, "use_dpop_nonce")(client =>
        client
          .newToken()
          .flatMap(token =>
            client
              .newProof(token, Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
              .flatMap(client.get(token, _))
          )
      )
    ),
    suite("the Authorization header itself")(
      test("an unknown scheme is refused without an error code, like no credentials") {
        for {
          client <- ZIO.service[TestResourceServer]
          token  <- client.newToken()
          proof  <- client.newProof(token, None)
          reply  <- TestHttpClient.send(
                     client.port,
                     "/me",
                     List("Authorization" -> s"Basic $token", "DPoP" -> proof)
                   )
        } yield assertTrue(reply.status == 401, !challenge(reply).contains("error"))
      },
      test("the DPoP scheme is matched without regard to case") {
        for {
          client <- ZIO.service[TestResourceServer]
          token  <- client.newToken()
          reply  <- client
                     .nonce(token)
                     .flatMap(nonce => client.newProof(token, Some(nonce)))
                     .flatMap(proof =>
                       TestHttpClient.send(
                         client.port,
                         "/me",
                         List("Authorization" -> s"dpop $token", "DPoP" -> proof)
                       )
                     )
        } yield assertTrue(reply.status == 200)
      }
    ),
    suite("the sender constraint (cnf) must be a DPoP key")(
      refuses("a token with no cnf (a bearer token)", 401, "invalid_token")(
        forgedToken(claims = _ - "cnf")
      ),
      refuses("a token bound only to a client certificate", 401, "invalid_token")(
        forgedToken(claims = _.updated("cnf", s"""{"x5t#S256":"${"A" * 43}"}"""))
      ),
      refuses("a token bound to both a DPoP key and a certificate", 401, "invalid_token")(
        forgedToken(claims =
          _.updated("cnf", s"""{"jkt":"${thumbprint(clientKey)}","x5t#S256":"${"A" * 43}"}""")
        )
      )
    ),
    suite("htu normalization still accepts an equivalent address (RFC 3986)")(
      test("an uppercase host") {
        acceptsHtu("\"https://API.EXAMPLE/v1/me\"")
      },
      test("the default port written out") {
        acceptsHtu("\"https://api.example:443/v1/me\"")
      }
    ),
    suite("a valid token in another shape is still accepted")(
      test("an aud array that also names us") {
        acceptsToken(_.updated("aud", "[\"https://other.example\",\"https://api.example\"]"))
      }
    )
  ).provideShared(ZLayer.scoped(TestResourceServer.start()))
    @@ TestAspect.withLiveClock @@ TestAspect.silentLogging @@ TestAspect.timeout(60.seconds)

  private def acceptsHtu(htu: String) =
    for {
      client <- ZIO.service[TestResourceServer]
      token  <- client.newToken()
      reply  <- client.getWithNonce(token, _.updated("htu", htu))
    } yield assertTrue(
      reply.status == 200,
      reply.body == """{"subject":"user-1","client":"client-1","scope":"profile:read"}"""
    )

  private def acceptsToken(claims: Map[String, String] => Map[String, String]) =
    for {
      client <- ZIO.service[TestResourceServer]
      token  <- client.newToken(claims = claims)
      reply  <- client.getWithNonce(token)
    } yield assertTrue(
      reply.status == 200,
      reply.body == """{"subject":"user-1","client":"client-1","scope":"profile:read"}"""
    )

}
