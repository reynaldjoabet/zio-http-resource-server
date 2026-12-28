package resourceserver.service.token

import zio.*
import zio.test.*

import resourceserver.model.{Scope, ScopeToken}
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.jose.Subject
import resourceserver.model.token.AccessTokenClaims
import resourceserver.repository.keys.SigningKeyRepository
import resourceserver.testkit.TestCredentials.*
import com.nimbusds.jose.jwk.{ECKey, JWK, KeyUse}
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jose.Algorithm

object AccessTokenVerifierSpec extends ZIOSpecDefault {

  private def verify(
      token: String,
      signingKeyRepository: SigningKeyRepository = signingKeys
  ): IO[AuthError, AccessTokenClaims] =
    TestClock.setTime(now) *> AccessTokenVerifier(config, signingKeyRepository).verify(
      accessToken(token)
    )

  private def refuses(name: String, accessTokenError: AccessTokenError)(token: => String) =
    test(s"refuses $name") {
      verify(token).either.map(found =>
        assertTrue(found == Left(AuthError.InvalidToken(accessTokenError)))
      )
    }

  private def accepts(name: String)(token: => String) =
    test(s"accepts $name")(verify(token).as(assertCompletes))

  private def withKey(key: JWK): SigningKeyRepository = fixedKeys(key)
  private def seconds(offset: Long): String           = (now.getEpochSecond + offset).toString

  def spec = suite("AccessTokenVerifier")(
    test("a valid token gives its claims") {
      verify(token()).map(accessTokenClaims =>
        assertTrue(
          accessTokenClaims.sub == Subject("user-1"),
          accessTokenClaims.scope.contains(
            Scope(ScopeToken("accounts:read"), ScopeToken("accounts:write"))
          )
        )
      )
    },
    accepts("PS256")(
      token(_ ++ Map("alg" -> "\"PS256\"", "kid" -> "\"rsa\""), sign = withPS256(serverRSAKey))
    ),
    test("accepts Ed25519 under both names, and refuses a wrong signature of it") {
      val (sign, key)    = ed25519("server")
      val (wrongSign, _) = ed25519("server")
      ZIO
        .foreach(List("Ed25519", "EdDSA")) { name =>
          for {
            _     <- verify(token(_.updated("alg", s"\"$name\""), sign = sign), withKey(key))
            found <-
              verify(token(_.updated("alg", s"\"$name\""), sign = wrongSign), withKey(key)).either
          } yield assertTrue(found == Left(AuthError.InvalidToken(AccessTokenError.BadSignature)))
        }
        .map(_.reduce(_ && _))
    },
    accepts("the long form of the type")(token(_.updated("typ", "\"application/at+jwt\""))),
    accepts("a token without a kid")(token(_ - "kid")),
    accepts("several audiences, when this API is one")(
      token(claims = _.updated("aud", """["https://other.example","https://api.example"]"""))
    ),
    accepts("clocks that differ by 10 seconds")(token(claims = _.updated("iat", seconds(10)))),
    refuses("a text that is not a JWT", AccessTokenError.Malformed)("opaque-token"),
    refuses("an ID token", AccessTokenError.WrongType)(token(_.updated("typ", "\"JWT\""))),
    refuses("a token without a type", AccessTokenError.WrongType)(token(_ - "typ")),
    refuses("a DPoP proof as a token", AccessTokenError.WrongType)(
      token(_.updated("typ", "\"dpop+jwt\""))
    ),
    refuses("RS256, which FAPI 2.0 does not allow", AccessTokenError.AlgorithmNotAllowed)(
      token(_ ++ Map("alg" -> "\"RS256\"", "kid" -> "\"rsa\""), sign = withRS256(serverRSAKey))
    ),
    refuses("HS256 with the public key as the secret", AccessTokenError.AlgorithmNotAllowed)(
      token(
        _.updated("alg", "\"HS256\""),
        sign = withHS256(serverKey.toPublicJWK.toJSONString.getBytes)
      )
    ),
    test("refuses the algorithm none, with and without a signature") {
      val signed = token(_.updated("alg", "\"none\""))
      ZIO
        .foreach(List(signed, signed.take(signed.lastIndexOf('.') + 1)))(verify(_).either)
        .map(found =>
          assertTrue(found.forall(_ == Left(AuthError.InvalidToken(AccessTokenError.Malformed))))
        )
    },
    refuses("a crit header, which names extensions we do not have", AccessTokenError.Malformed)(
      token(_ ++ Map("crit" -> "[\"x\"]", "x" -> "1"))
    ),
    refuses("an unknown kid", AccessTokenError.UnknownKey)(token(_.updated("kid", "\"other\""))),
    refuses("a key of another kind than the algorithm", AccessTokenError.UnknownKey)(
      token(_.updated("kid", "\"rsa\""))
    ),
    refuses("a signature of another key with the same kid", AccessTokenError.BadSignature)(
      token(sign = withES256(otherKey))
    ),
    test("does not trust a key in the header of the token") {
      verify(
        token(_.updated("jwk", otherKey.toPublicJWK.toJSONString), sign = withES256(otherKey))
      ).either
        .map(found =>
          assertTrue(found == Left(AuthError.InvalidToken(AccessTokenError.BadSignature)))
        )
    },
    test("refuses claims that were changed after signing") {
      val parts  = token().split('.')
      val others = token(claims = _.updated("sub", "\"admin\"")).split('.')
      verify(s"${parts(0)}.${others(1)}.${parts(2)}").either
        .map(found =>
          assertTrue(found == Left(AuthError.InvalidToken(AccessTokenError.BadSignature)))
        )
    },
    test("refuses a key that is for encryption, or for another algorithm") {
      val keys = List(
        ECKey.Builder(serverKey).keyUse(KeyUse.ENCRYPTION).build,
        ECKey.Builder(serverKey).algorithm(Algorithm("ECDH-ES")).build
      )
      ZIO
        .foreach(keys)(key => verify(token(), withKey(key)).either)
        .map(found =>
          assertTrue(found.forall(_ == Left(AuthError.InvalidToken(AccessTokenError.UnknownKey))))
        )
    },
    test("refuses an RSA key of less than 2048 bits") {
      val weak = RSAKeyGenerator(1024, true).keyID("rsa").generate
      verify(
        token(_ ++ Map("alg" -> "\"PS256\"", "kid" -> "\"rsa\""), sign = withPS256(weak)),
        withKey(weak)
      ).either
        .map(found =>
          assertTrue(found == Left(AuthError.InvalidToken(AccessTokenError.UnknownKey)))
        )
    },
    test("tries every key with the same kid") {
      val both = fixedKeys(otherKey, serverKey)
      verify(token(), both).as(assertCompletes)
    },
    refuses("another issuer", AccessTokenError.WrongIssuer)(
      token(claims = _.updated("iss", "\"https://as.example/\""))
    ),
    refuses("another audience", AccessTokenError.WrongAudience)(
      token(claims = _.updated("aud", "\"https://other.example\""))
    ),
    refuses("an expired token", AccessTokenError.Expired)(
      token(claims = _.updated("exp", seconds(-10)))
    ),
    accepts("a token that expired within the clock skew")(
      token(claims = _.updated("exp", seconds(-9)))
    ),
    refuses("a token from the future", AccessTokenError.NotYetValid)(
      token(claims = _.updated("iat", seconds(11)))
    ),
    refuses("a token before its nbf", AccessTokenError.NotYetValid)(
      token(claims = _.updated("nbf", seconds(11)))
    ),
    test("refuses a token without one of the required claims, and names it") {
      ZIO
        .foreach(List("iss", "exp", "aud", "sub", "client_id", "iat", "jti")) { name =>
          verify(token(claims = _ - name)).either.map {
            case Left(AuthError.InvalidToken(AccessTokenError.InvalidClaims(message))) =>
              message.contains(name)
            case _ => false
          }
        }
        .map(found => assertTrue(found.forall(identity)))
    },
    test("says when the keys cannot be read") {
      val unavailableSigningKeyRepository: SigningKeyRepository =
        _ => ZIO.fail(AuthError.Unavailable("keys"))
      verify(token(), unavailableSigningKeyRepository).either.map(found =>
        assertTrue(found == Left(AuthError.Unavailable("keys")))
      )
    }
  )

}
