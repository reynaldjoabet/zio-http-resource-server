package resourceserver.service.dpop

import java.math.BigInteger
import java.time.Instant

import zio.*
import zio.test.*

import resourceserver.config.dpop.DpopProofConfig
import resourceserver.model.dpop.{DpopNonce, HttpMethod, HttpTargetUri, ReceivedRequest}
import resourceserver.model.error.{AccessTokenError, AuthError, DpopProofError}
import resourceserver.model.error.AuthDependency
import resourceserver.model.jose.{JwkThumbprint, SignatureAlgorithms, SignedJwt}
import resourceserver.repository.dpop.{InMemoryUsedProofRepository, UsedProofRepository}
import resourceserver.testkit.TestCredentials.*
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.util.Base64URL

object DpopProofVerifierSpec extends ZIOSpecDefault {

  private val valid = token()

  private val bound = JwkThumbprint
    .either(thumbprint(clientKey))
    .fold(message => throw AssertionError(message), identity)

  private def verifier: URIO[Scope, DpopProofVerifier] =
    TestClock.setTime(now) *> InMemoryUsedProofRepository.make.map(
      DpopProofVerifier(DpopProofConfig(), nonceService, _)
    )

  private def verify(
      proofs: List[String],
      receivedRequest: ReceivedRequest = request
  ): ZIO[Scope, AuthError, Option[DpopNonce]] =
    verifier.flatMap(_.verify(proofs, receivedRequest, accessToken(valid), bound))

  private def refuses(name: String, dpopProofError: DpopProofError)(proofs: => List[String]) =
    test(s"refuses $name") {
      verify(proofs).either.map(verificationResult =>
        assertTrue(verificationResult == Left(AuthError.InvalidDpopProof(dpopProofError)))
      )
    }

  private def isNonceNeeded(verificationResult: Either[AuthError, Any]): Boolean =
    verificationResult match {
      case Left(AuthError.UseDpopNonce(_)) => true
      case _                               => false
    }

  private def seconds(offset: Long): String = (now.getEpochSecond + offset).toString

  def spec = suite("DpopProofVerifier")(
    test("accepts a valid proof")(verify(List(proof(valid))).as(assertCompletes)),
    test("the example of RFC 9449 section 7.1 only needs a nonce, but is wrong for another path") {
      val example =
        "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0Rs" +
          "cEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2" +
          "In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm9" +
          "0ZWN0ZWRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNFc05yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVF" +
          "FbyJ9.2oW9RP35yRqzhrtNP86L-Ey71EOptxRimPPToA1plemAgR6pxHF8y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA"
      val sentAccessToken = accessToken("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU")
      val key             = JwkThumbprint("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
      val uri             = HttpTargetUri("https://resource.example.org/protectedresource")
      for {
        dpopProofVerifier  <- verifier
        _                  <- TestClock.setTime(Instant.ofEpochSecond(1562262618L))
        verificationResult <-
          dpopProofVerifier
            .verify(
              List(example),
              ReceivedRequest(HttpMethod("GET"), HttpTargetUri("https://resource.example.org/x")),
              sentAccessToken,
              key
            )
            .either
        // The nonce is checked after everything else
        right <-
          dpopProofVerifier
            .verify(List(example), ReceivedRequest(HttpMethod("GET"), uri), sentAccessToken, key)
            .either
      } yield assertTrue(
        verificationResult == Left(AuthError.InvalidDpopProof(DpopProofError.WrongUri)),
        isNonceNeeded(right)
      )
    },
    test("accepts PS256 and Ed25519") {
      val (sign, key)                                                     = ed25519("a")
      val rsa                                                             = serverRSAKey
      def check(name: String, jwk: com.nimbusds.jose.jwk.JWK, sign: Sign) =
        verifier.flatMap(
          _.verify(
            List(
              proof(
                valid,
                _ ++ Map("alg" -> s"\"$name\"", "jwk" -> jwk.toPublicJWK.toJSONString),
                sign = sign
              )
            ),
            request,
            accessToken(valid),
            JwkThumbprint.assume(thumbprint(jwk))
          )
        )
      (check("Ed25519", key, sign) *> check("PS256", rsa, withPS256(rsa))).as(assertCompletes)
    },
    test("accepts only the algorithms of the setting") {
      val onlyPS256 = DpopProofConfig(algorithms = valueOf(SignatureAlgorithms.parse("PS256")))
      for {
        _          <- TestClock.setTime(now)
        usedProofs <- InMemoryUsedProofRepository.make
        es256      <- DpopProofVerifier(onlyPS256, nonceService, usedProofs)
                   .verify(List(proof(valid)), request, accessToken(valid), bound)
                   .either
      } yield assertTrue(
        es256 == Left(AuthError.InvalidDpopProof(DpopProofError.AlgorithmNotAllowed))
      )
    },
    refuses("a request without a proof", DpopProofError.Missing)(Nil),
    refuses("two proofs", DpopProofError.MultipleProofs)(List(proof(valid), proof(valid))),
    refuses("a text that is not a JWT", DpopProofError.Malformed)(List("abc")),
    refuses("two proofs in one header", DpopProofError.Malformed)(
      List(s"${proof(valid)}, ${proof(valid)}")
    ),
    refuses("an access token as a proof", DpopProofError.WrongType)(
      List(proof(valid, _.updated("typ", "\"at+jwt\"")))
    ),
    refuses("an algorithm with a shared secret", DpopProofError.AlgorithmNotAllowed)(
      List(proof(valid, _.updated("alg", "\"HS256\""), sign = withHS256(new Array[Byte](32))))
    ),
    refuses("a proof without a key", DpopProofError.InvalidOrMissingJwk)(
      List(proof(valid, _ - "jwk"))
    ),
    test("refuses a proof that contains the private key") {
      verify(List(proof(valid, _.updated("jwk", clientKey.toJSONString)))).either.map(
        verificationResult => assertTrue(verificationResult.isLeft)
      )
    },
    refuses("a signature of another key than the one in the header", DpopProofError.BadSignature)(
      List(proof(valid, sign = withES256(otherKey)))
    ),
    test("refuses a proof with another key than the one the token is bound to") {
      verify(
        List(
          proof(
            valid,
            _.updated("jwk", otherKey.toPublicJWK.toJSONString),
            sign = withES256(otherKey)
          )
        )
      ).either
        .map(verificationResult =>
          assertTrue(
            verificationResult == Left(AuthError.InvalidToken(AccessTokenError.KeyBindingMismatch))
          )
        )
    },
    // The key in the proof is the sender's choice, and one can be made that takes 100 times as long to check
    test("compares the key with that of the token before it calculates anything with it") {
      verify(
        List(
          proof(
            valid,
            _.updated("jwk", otherKey.toPublicJWK.toJSONString),
            sign = _ => new Array[Byte](64)
          )
        )
      ).either
        .map(verificationResult =>
          assertTrue(
            verificationResult == Left(AuthError.InvalidToken(AccessTokenError.KeyBindingMismatch))
          )
        )
    },
    test("refuses RSA keys that are expensive to check, also when the token is bound to one") {
      def key(modulusBits: Int, exponent: BigInteger) = RSAKey
        .Builder(
          Base64URL.encode(BigInteger.ONE.shiftLeft(modulusBits - 1).setBit(0)),
          Base64URL.encode(exponent)
        )
        .build
      val usual = BigInteger.valueOf(65537)
      val keys  = List(
        key(2048, BigInteger.ONE.shiftLeft(2000).setBit(0)),
        key(2048, BigInteger.ONE.shiftLeft(64).setBit(0)),
        key(8200, usual)
      )
      ZIO
        .foreach(keys)(jwk =>
          verifier.flatMap(
            _.verify(
              List(
                proof(
                  valid,
                  _ ++ Map("alg" -> "\"PS256\"", "jwk" -> jwk.toJSONString),
                  sign = _ => new Array[Byte](256)
                )
              ),
              request,
              accessToken(valid),
              JwkThumbprint.assume(thumbprint(jwk))
            ).either
          )
        )
        .map(verificationResults =>
          assertTrue(
            verificationResults.distinct == List(
              Left(AuthError.InvalidDpopProof(DpopProofError.BadSignature))
            )
          ) && assertTrue(
            !keys.exists(jwk =>
              SignedJwt
                .read(
                  proof(
                    valid,
                    _ ++ Map("alg" -> "\"PS256\"", "jwk" -> jwk.toJSONString),
                    sign = _ => new Array[Byte](256)
                  )
                )
                .exists(_.canBeVerifiedBy(jwk))
            )
          )
        )
    },
    refuses("a proof for another token", DpopProofError.InvalidOrMissingAccessTokenHash)(
      List(proof("another-token"))
    ),
    refuses("a proof without ath", DpopProofError.InvalidOrMissingAccessTokenHash)(
      List(proof(valid, claims = _ - "ath"))
    ),
    refuses("a proof for another method", DpopProofError.WrongMethod)(
      List(proof(valid, claims = _.updated("htm", "\"POST\"")))
    ),
    refuses("a method in lower case", DpopProofError.WrongMethod)(
      List(proof(valid, claims = _.updated("htm", "\"get\"")))
    ),
    test("refuses a proof for another address") {
      ZIO
        .foreach(
          List(
            "https://api.example/accounts/1",
            "https://api.example/Accounts",
            "https://api.example/accounts/",
            "http://api.example/accounts",
            "https://api.example:8443/accounts",
            "https://evil.example/accounts",
            "https://api.example@evil.example/accounts",
            "https://user@api.example/accounts",
            "https://api.example/%2Faccounts"
          )
        )(uri => verify(List(proof(valid, claims = _.updated("htu", s"\"$uri\"")))).either)
        .map(verificationResults =>
          assertTrue(
            verificationResults
              .forall(_ == Left(AuthError.InvalidDpopProof(DpopProofError.WrongUri)))
          )
        )
    },
    test("accepts the same address in another form, ignoring query and fragment (RFC 9449 4.3)") {
      ZIO
        .foreachDiscard(
          List(
            "HTTPS://API.example/accounts",
            "https://api.example:443/accounts",
            "https://api.example/%61ccounts",
            "https://api.example/accounts?page=1&sort=asc",
            "https://api.example/accounts#section",
            "https://api.example/accounts?page=1#section"
          )
        )(uri => verify(List(proof(valid, claims = _.updated("htu", s"\"$uri\"")))))
        .as(assertCompletes)
    },
    test("refuses another path or host even when the right address is hidden in query or fragment") {
      ZIO
        .foreach(
          List(
            "https://api.example/other?https://api.example/accounts",
            "https://evil.example/accounts?https://api.example/accounts",
            "https://api.example/other#/accounts",
            "https://api.example/accounts/1?x=1"
          )
        )(uri => verify(List(proof(valid, claims = _.updated("htu", s"\"$uri\"")))).either)
        .map(results =>
          assertTrue(results.forall(_ == Left(AuthError.InvalidDpopProof(DpopProofError.WrongUri))))
        )
    },
    test("respects optional exp and nbf claims in a proof") {
      for {
        expired   <- verify(List(proof(valid, claims = _.updated("exp", seconds(-11))))).either
        validExp  <- verify(List(proof(valid, claims = _.updated("exp", seconds(-9))))).either
        futureNbf <- verify(List(proof(valid, claims = _.updated("nbf", seconds(11))))).either
        validNbf  <- verify(List(proof(valid, claims = _.updated("nbf", seconds(10))))).either
      } yield assertTrue(
        expired == Left(AuthError.InvalidDpopProof(DpopProofError.Expired)),
        validExp.isRight,
        futureNbf == Left(AuthError.InvalidDpopProof(DpopProofError.NotYetValid)),
        validNbf.isRight
      )
    },
    refuses("a proof that is too old", DpopProofError.Expired)(
      List(proof(valid, claims = _.updated("iat", seconds(-61))))
    ),
    refuses("a proof from the future", DpopProofError.NotYetValid)(
      List(proof(valid, claims = _.updated("iat", seconds(11))))
    ),
    test("accepts a proof at both ends of its time") {
      ZIO
        .foreachDiscard(List(-60L, 10L))(offset =>
          verify(List(proof(valid, claims = _.updated("iat", seconds(offset)))))
        )
        .as(assertCompletes)
    },
    test("refuses a proof without one of the required claims, and names it") {
      ZIO
        .foreach(List("jti", "htm", "htu", "iat")) { name =>
          verify(List(proof(valid, claims = _ - name))).either.map {
            case Left(AuthError.InvalidDpopProof(DpopProofError.InvalidClaims(message))) =>
              message.contains(name)
            case _ => false
          }
        }
        .map(allChecks => assertTrue(allChecks.forall(identity)))
    },
    test("refuses a proof that was used, until the last moment at which it is valid") {
      for {
        dpopProofVerifier <- verifier
        once               = dpopProofVerifier.verify(List(proof(valid)), request, accessToken(valid), bound)
        _                 <- once
        again             <- once.either
        _                 <- TestClock.setTime(now.plusSeconds(60))
        atTheEnd          <- once.either
        _                 <- TestClock.setTime(now.plusSeconds(61))
        after             <- once.either
      } yield assertTrue(
        again == Left(AuthError.InvalidDpopProof(DpopProofError.Replayed)),
        atTheEnd == Left(AuthError.InvalidDpopProof(DpopProofError.Replayed)),
        after == Left(AuthError.InvalidDpopProof(DpopProofError.Expired))
      )
    },
    test("asks for a nonce when there is none, or one of another server, and gives a fresh one") {
      val foreign = DpopNonceService.createAt(nonceKey(), now)
      for {
        dpopProofVerifier <- verifier
        send               = (claims: Map[String, String] => Map[String, String]) =>
                 dpopProofVerifier
                   .verify(List(proof(valid, claims = claims)), request, accessToken(valid), bound)
                   .either
        none      <- send(_ - "nonce")
        other     <- send(_.updated("nonce", s"\"$foreign\""))
        freshNonce = none match {
                       case Left(AuthError.UseDpopNonce(nonce)) => nonce
                       case _                                   => ""
                     }
        // With the same jti, which was not used up
        again <- send(_.updated("nonce", s"\"$freshNonce\""))
      } yield assertTrue(isNonceNeeded(none), isNonceNeeded(other), again == Right(None))
    },
    test("gives a new nonce with the answer when the client's is getting old") {
      val oldDpopNonce = nonceFrom(now.minusSeconds(200))
      verify(List(proof(valid, claims = _.updated("nonce", s"\"$oldDpopNonce\"")))).map(
        nextDpopNonce => assertTrue(nextDpopNonce.isDefined)
      )
    },
    test("a proof that is refused does not use up its jti") {
      for {
        dpopProofVerifier <- verifier
        refused           <- dpopProofVerifier
                     .verify(
                       List(proof(valid, claims = _.updated("htm", "\"POST\""))),
                       request,
                       accessToken(valid),
                       bound
                     )
                     .either
        _ <- dpopProofVerifier.verify(List(proof(valid)), request, accessToken(valid), bound)
      } yield assertTrue(refused.isLeft)
    },
    test("of many requests with the same proof at once, one is accepted") {
      for {
        dpopProofVerifier   <- verifier
        sent                 = proof(valid)
        verificationResults <-
          ZIO.foreachPar(1 to 200)(_ =>
            dpopProofVerifier.verify(List(sent), request, accessToken(valid), bound).either
          )
      } yield assertTrue(verificationResults.count(_.isRight) == 1)
    },
    test("says when the used proofs cannot be read") {
      val unavailableUsedProofRepository: UsedProofRepository =
        (_, _) => ZIO.fail(AuthError.DependencyUnavailable(AuthDependency.ProofStore))
      TestClock.setTime(now) *>
        DpopProofVerifier(DpopProofConfig(), nonceService, unavailableUsedProofRepository)
          .verify(List(proof(valid)), request, accessToken(valid), bound)
          .either
          .map(verificationResult =>
            assertTrue(
              verificationResult == Left(AuthError.DependencyUnavailable(AuthDependency.ProofStore))
            )
          )
    }
  )

}
