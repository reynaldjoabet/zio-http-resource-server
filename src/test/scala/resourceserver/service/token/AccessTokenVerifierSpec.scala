package resourceserver.service.token

import zio.*
import zio.test.*

import resourceserver.infra.CacheMetrics
import resourceserver.model.{OAuthScope, ScopeToken}
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.error.AuthDependency
import resourceserver.model.jose.{SignatureAlgorithms, Subject}
import resourceserver.model.token.AccessTokenClaims
import resourceserver.repository.keys.SigningKeyRepository
import resourceserver.testkit.TestCredentials.*
import com.nimbusds.jose.jwk.{ECKey, JWK, KeyOperation, KeyUse}
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jose.Algorithm

object AccessTokenVerifierSpec extends ZIOSpecDefault {

  private def verify(
      token: String,
      signingKeyRepository: SigningKeyRepository = signingKeys
  ): IO[AuthError, AccessTokenClaims] =
    TestClock.setTime(now) *>
      AccessTokenVerifier.make(config, signingKeyRepository).flatMap(_.verify(accessToken(token)))

  private def refuses(name: String, accessTokenError: AccessTokenError)(token: => String) =
    test(s"refuses $name") {
      verify(token).either.map(verificationResult =>
        assertTrue(verificationResult == Left(AuthError.InvalidToken(accessTokenError)))
      )
    }

  private def accepts(name: String)(token: => String) =
    test(s"accepts $name")(verify(token).as(assertCompletes))

  // Valid until 300 seconds after `now`, and 10 more for the clocks
  private val remembered: String = token()

  private def withKey(key: JWK): SigningKeyRepository = fixedKeys(key)
  private def seconds(offset: Long): String           = (now.getEpochSecond + offset).toString

  def spec = suite("AccessTokenVerifier")(
    test("a valid token gives its claims") {
      verify(token()).map(accessTokenClaims =>
        assertTrue(
          accessTokenClaims.sub == Subject("user-1"),
          accessTokenClaims.scope.contains(
            OAuthScope(ScopeToken("accounts:read"), ScopeToken("accounts:write"))
          )
        )
      )
    },
    accepts("PS256")(
      token(_ ++ Map("alg" -> "\"PS256\"", "kid" -> "\"rsa\""), sign = withPS256(serverRSAKey))
    ),
    test("accepts only the algorithms of the setting") {
      val onlyPS256 = config.copy(algorithms = valueOf(SignatureAlgorithms.parse("PS256")))
      val ps256     = token(
        _ ++ Map("alg" -> "\"PS256\"", "kid" -> "\"rsa\""),
        sign = withPS256(serverRSAKey)
      )
      for {
        _        <- TestClock.setTime(now)
        verifier <- AccessTokenVerifier.make(onlyPS256, signingKeys)
        _        <- verifier.verify(accessToken(ps256))
        es256    <- verifier.verify(accessToken(token())).either
      } yield assertTrue(
        es256 == Left(AuthError.InvalidToken(AccessTokenError.AlgorithmNotAllowed))
      )
    },
    test("accepts Ed25519 under both names, and refuses a wrong signature of it") {
      val (sign, key)    = ed25519("server")
      val (wrongSign, _) = ed25519("server")
      ZIO
        .foreach(List("Ed25519", "EdDSA")) { name =>
          for {
            _                  <- verify(token(_.updated("alg", s"\"$name\""), sign = sign), withKey(key))
            verificationResult <-
              verify(token(_.updated("alg", s"\"$name\""), sign = wrongSign), withKey(key)).either
          } yield assertTrue(
            verificationResult == Left(AuthError.InvalidToken(AccessTokenError.BadSignature))
          )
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
        .map(verificationResults =>
          assertTrue(
            verificationResults
              .forall(_ == Left(AuthError.InvalidToken(AccessTokenError.Malformed)))
          )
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
        .map(verificationResult =>
          assertTrue(
            verificationResult == Left(AuthError.InvalidToken(AccessTokenError.BadSignature))
          )
        )
    },
    test("refuses claims that were changed after signing") {
      val parts  = token().split('.')
      val others = token(claims = _.updated("sub", "\"admin\"")).split('.')
      verify(s"${parts(0)}.${others(1)}.${parts(2)}").either
        .map(verificationResult =>
          assertTrue(
            verificationResult == Left(AuthError.InvalidToken(AccessTokenError.BadSignature))
          )
        )
    },
    test("refuses a key that is for encryption, wrong key_ops, or another algorithm") {
      val keys = List(
        ECKey.Builder(serverKey).keyUse(KeyUse.ENCRYPTION).build,
        ECKey.Builder(serverKey).keyOperations(java.util.Set.of(KeyOperation.ENCRYPT)).build,
        ECKey.Builder(serverKey).algorithm(Algorithm("ECDH-ES")).build
      )
      ZIO
        .foreach(keys)(key => verify(token(), withKey(key)).either)
        .map(verificationResults =>
          assertTrue(
            verificationResults
              .forall(_ == Left(AuthError.InvalidToken(AccessTokenError.UnknownKey)))
          )
        )
    },
    test("refuses an RSA key of less than 2048 bits") {
      val weak = RSAKeyGenerator(1024, true).keyID("rsa").generate
      verify(
        token(_ ++ Map("alg" -> "\"PS256\"", "kid" -> "\"rsa\""), sign = withPS256(weak)),
        withKey(weak)
      ).either
        .map(verificationResult =>
          assertTrue(
            verificationResult == Left(AuthError.InvalidToken(AccessTokenError.UnknownKey))
          )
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
    refuses("a token with auth_time in the future", AccessTokenError.NotYetValid)(
      token(claims = _.updated("auth_time", seconds(11)))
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
        .map(allChecks => assertTrue(allChecks.forall(identity)))
    },
    test("refuses a token that it remembers once it has expired") {
      for {
        accessTokenVerifier <- AccessTokenVerifier.make(config, signingKeys)
        _                   <- TestClock.setTime(now)
        first               <- accessTokenVerifier.verify(accessToken(remembered)).either
        _                   <- TestClock.setTime(now.plusSeconds(309))
        justBefore          <- accessTokenVerifier.verify(accessToken(remembered)).either
        _                   <- TestClock.setTime(now.plusSeconds(310))
        after               <- accessTokenVerifier.verify(accessToken(remembered)).either
      } yield assertTrue(
        first.isRight,
        justBefore == first,
        after == Left(AuthError.InvalidToken(AccessTokenError.Expired))
      )
    },
    test("refuses a token that it remembers once its key is withdrawn, replaced or not readable") {
      val available: IO[AuthError.DependencyUnavailable, List[JWK]] =
        ZIO.succeed(List(serverKey.toPublicJWK))
      val unavailable = new AuthError.DependencyUnavailable(AuthDependency.SigningKeys)
      for {
        keys                <- Ref.make(available)
        accessTokenVerifier <- AccessTokenVerifier.make(config, _ => keys.get.flatten)
        _                   <- TestClock.setTime(now)
        ask                  = accessTokenVerifier.verify(accessToken(remembered)).either
        first               <- ask
        _                   <- keys.set(ZIO.succeed(Nil))
        withdrawn           <- ask
        _                   <- keys.set(ZIO.succeed(List(otherKey.toPublicJWK)))
        replaced            <- ask
        _                   <- keys.set(ZIO.fail(unavailable))
        notReadable         <- ask
        _                   <- keys.set(available)
        back                <- ask
      } yield assertTrue(
        first.isRight,
        withdrawn == Left(AuthError.InvalidToken(AccessTokenError.UnknownKey)),
        replaced == Left(AuthError.InvalidToken(AccessTokenError.BadSignature)),
        notReadable == Left(unavailable),
        back == first
      )
    },
    test("a cached token still needs its actual signer among keys sharing a kid") {
      val signer = serverKey.toPublicJWK
      val other  = otherKey.toPublicJWK
      ZIO.tagged("test", "cached signer") {
        for {
          keys       <- Ref.make(List[JWK](other, signer))
          verifier   <- AccessTokenVerifier.make(config, _ => keys.get)
          _          <- TestClock.setTime(now)
          first      <- verifier.verify(accessToken(remembered))
          _          <- keys.set(List(signer, other))
          reordered  <- verifier.verify(accessToken(remembered))
          _          <- keys.set(List(other))
          withdrawn  <- verifier.verify(accessToken(remembered)).either
          _          <- keys.set(List(new ECKey.Builder(signer).keyUse(KeyUse.ENCRYPTION).build()))
          repurposed <- verifier.verify(accessToken(remembered)).either
          _          <- keys.set(List(new ECKey.Builder(signer).build()))
          refreshed  <- verifier.verify(accessToken(remembered))
          hits       <- CacheMetrics.AccessTokens.hits.value
          misses     <- CacheMetrics.AccessTokens.misses.value
        } yield assertTrue(
          reordered == first,
          withdrawn == Left(AuthError.InvalidToken(AccessTokenError.BadSignature)),
          repurposed == Left(AuthError.InvalidToken(AccessTokenError.UnknownKey)),
          refreshed == first,
          hits.count == 1.0,
          misses.count == 2.0
        )
      }
    },
    test("refuses a changed token after the right one, and the right one still works") {
      val other = token(claims = _.updated("sub", "\"admin\""))
      val parts = remembered.split('.')
      val wrong = List(
        s"${parts(0)}.${other.split('.')(1)}.${parts(2)}",
        s"${parts(0)}.${parts(1)}.${other.split('.')(2)}"
      )
      for {
        accessTokenVerifier <- AccessTokenVerifier.make(config, signingKeys)
        _                   <- TestClock.setTime(now)
        first               <- accessTokenVerifier.verify(accessToken(remembered)).either
        verificationResults <- ZIO.foreach(wrong ++ wrong)(changed =>
                                 accessTokenVerifier.verify(accessToken(changed)).either
                               )
        again <- accessTokenVerifier.verify(accessToken(remembered)).either
      } yield assertTrue(
        first.isRight,
        verificationResults.forall(
          _ == Left(AuthError.InvalidToken(AccessTokenError.BadSignature))
        ),
        again == first
      )
    },
    test("returns oversized claims without caching them") {
      val large = accessToken(token(claims = _.updated("extra", "\"" + ("x" * 9000) + "\"")))
      ZIO.tagged("test", "large claims") {
        for {
          verifier <- AccessTokenVerifier.make(config, signingKeys)
          _        <- TestClock.setTime(now)
          result   <- verifier.verify(large).repeatN(1)
          misses   <- CacheMetrics.AccessTokens.misses.value
        } yield assertTrue(!result.rawTokenClaims.isEmpty, misses.count == 2.0)
      }
    },
    test("counts the lookups of valid tokens, and not those of tokens that anybody can make up") {
      val forged = token(sign = withES256(otherKey))
      // A label of its own, because the counters are shared by all tests
      ZIO.tagged("test", "token lookups") {
        for {
          accessTokenVerifier <- AccessTokenVerifier.make(config, signingKeys)
          _                   <- TestClock.setTime(now)
          _                   <- accessTokenVerifier.verify(accessToken(remembered)).repeatN(3)
          refused             <- accessTokenVerifier.verify(accessToken(forged)).either.repeatN(4)
          hits                <- CacheMetrics.AccessTokens.hits.value
          misses              <- CacheMetrics.AccessTokens.misses.value
        } yield assertTrue(
          refused == Left(AuthError.InvalidToken(AccessTokenError.BadSignature)),
          hits.count == 3.0,
          misses.count == 1.0
        )
      }
    },
    test("gives each of many tokens at the same moment its own claims") {
      val tokens = Vector.tabulate(20)(n => token(claims = _.updated("sub", s"\"user-$n\"")))
      for {
        accessTokenVerifier <- AccessTokenVerifier.make(config, signingKeys)
        _                   <- TestClock.setTime(now)
        subjectsByIndex     <-
          ZIO.foreachPar(Vector.range(0, 400))(n =>
            accessTokenVerifier.verify(accessToken(tokens(n % 20))).map(n % 20 -> _.sub)
          )
      } yield assertTrue(
        subjectsByIndex.forall((n, subject) => subject == Subject.assume(s"user-$n"))
      )
    },
    test("says when the keys cannot be read") {
      val unavailableSigningKeyRepository: SigningKeyRepository =
        _ => ZIO.fail(AuthError.DependencyUnavailable(AuthDependency.SigningKeys))
      verify(token(), unavailableSigningKeyRepository).either.map(verificationResult =>
        assertTrue(
          verificationResult == Left(AuthError.DependencyUnavailable(AuthDependency.SigningKeys))
        )
      )
    }
  )

}
