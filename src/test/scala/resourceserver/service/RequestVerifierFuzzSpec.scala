package resourceserver.service

import zio.*
import zio.test.*

import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.Curve
import resourceserver.config.dpop.DpopProofConfig
import resourceserver.model.{Scope, ScopeToken, VerifiedRequest}
import resourceserver.model.error.AuthError
import resourceserver.model.introspection.IntrospectionResponse
import resourceserver.repository.dpop.InMemoryUsedProofRepository
import resourceserver.service.dpop.DpopProofVerifier
import resourceserver.service.introspection.RevocationService
import resourceserver.service.introspection.RevocationServiceSpec.config as introspection
import resourceserver.service.token.AccessTokenVerifier
import resourceserver.testkit.TestCredentials.*

/**
  * Property-based fuzzing of the request verifier. Instead of one named attack at a time, it
  * generates thousands of random and mutated tokens and proofs and checks one invariant: a request
  * is authorized only when it is a correctly signed, bound, fresh, in-scope token with its matching
  * proof. Everything else is refused, and nothing makes the verifier fail with a defect.
  *
  * This covers shapes of input that no hand-written list would think of. It runs against the real
  * [[RequestVerifier]] with a fixed clock, so it is fast and needs no server or database.
  */
object RequestVerifierFuzzSpec extends ZIOSpecDefault {

  private val read = Scope(ScopeToken("accounts:read"))

  private def verify(
      authorization: List[String],
      proofs: List[String]
  ): IO[AuthError, VerifiedRequest] =
    ZIO.scoped(for {
      _          <- TestClock.setTime(now)
      used       <- InMemoryUsedProofRepository.make
      revocation <- RevocationService.scoped(
                      _ => ZIO.succeed(IntrospectionResponse(active = true)),
                      introspection
                    )
      verifier = RequestVerifier(
                   AccessTokenVerifier(config, signingKeys),
                   DpopProofVerifier(DpopProofConfig(), nonceService, used),
                   revocation
                 )
      verified <- verifier.verify(authorization, proofs, request, Some(read))
    } yield verified)

  /**
    * True only when the verifier authorized the request. A defect would fail the test instead.
    */
  private def authorized(authorization: List[String], proofs: List[String]): UIO[Boolean] =
    verify(authorization, proofs).either.map(_.isRight)

  private def dpop(token: String): List[String] = List(s"DPoP $token")

  private def freshKey = ECKeyGenerator(Curve.P_256).keyID("server").generate

  // base64url and a few plausible shapes of junk a fuzzer should throw at a JWT reader
  private val b64char =
    Gen.elements((('A' to 'Z') ++ ('a' to 'z') ++ ('0' to '9') ++ Seq('-', '_'))*)

  private val segment = Gen.stringN(24)(b64char)

  private val junk: Gen[Any, String] = Gen.oneOf(
    Gen.asciiString,
    Gen.const(""),
    Gen.stringN(4096)(b64char),
    (segment <*> segment <*> segment).map((a, b, c) => s"$a.$b.$c"),
    (segment <*> segment).map((a, b) => s"$a.$b")
  )

  /**
    * Changes one character of a string, guaranteed to differ.
    */
  private def flip(text: String, at: Int): String =
    if (text.isEmpty) "A"
    else {
      val i = Math.floorMod(at, text.length)
      text.updated(i, if (text(i) == 'A') 'B' else 'A')
    }

  def spec = suite("RequestVerifier (fuzzing)")(
    test(
      "a valid token with its matching proof is authorized (the baseline the rest deviates from)"
    ) {
      val valid = token()
      authorized(dpop(valid), List(proof(valid))).map(ok => assertTrue(ok))
    },
    test("random junk in the headers is never authorized, and never crashes the verifier") {
      check(junk, junk, Gen.int(0, 2)) { (authJunk, proofJunk, proofCount) =>
        authorized(List(s"DPoP $authJunk"), List.fill(proofCount)(proofJunk))
          .map(ok => assertTrue(!ok))
      }
    },
    test("tampering with any one character of a valid token is never authorized") {
      val valid = token()
      val parts = valid.split('.')
      check(Gen.int(0, 2), Gen.int(0, 100_000)) { (segmentIndex, charIndex) =>
        val broken = parts.updated(segmentIndex, flip(parts(segmentIndex), charIndex)).mkString(".")
        authorized(dpop(broken), List(proof(valid))).map(ok => assertTrue(!ok))
      }
    },
    test("a token signed by any key other than the authorization server's is never authorized") {
      check(Gen.asciiString, Gen.asciiString) { (subject, scope) =>
        val forged = token(
          claims = _ ++ Map(
            "sub"   -> s"\"${subject.filter(_.isLetterOrDigit)}\"",
            "scope" -> s"\"$scope\""
          ),
          sign = with256(freshKey)
        )
        authorized(dpop(forged), List(proof(forged))).map(ok => assertTrue(!ok))
      }
    },
    test("for a valid token, a proof broken in any one dimension is never authorized") {
      val valid                         = token()
      val forgedProof: Gen[Any, String] = Gen.oneOf(
        Gen.stringN(43)(b64char).map(bad => proof(valid, claims = _.updated("ath", s"\"$bad\""))),
        Gen.stringN(28)(b64char).map(bad => proof(valid, claims = _.updated("nonce", s"\"$bad\""))),
        Gen
          .alphaNumericStringBounded(3, 12)
          .map(host => proof(valid, claims = _.updated("htu", s"\"https://$host.example/x\""))),
        Gen.const(proof(valid, sign = with256(freshKey))),
        Gen.const {
          val attacker = freshKey
          proof(
            valid,
            header = _.updated("jwk", attacker.toPublicJWK.toJSONString),
            sign = with256(attacker)
          )
        }
      )
      check(forgedProof)(bad => authorized(dpop(valid), List(bad)).map(ok => assertTrue(!ok)))
    }
  ) @@ TestAspect.samples(200) @@ TestAspect.silentLogging @@ TestAspect.timeout(120.seconds)

}
