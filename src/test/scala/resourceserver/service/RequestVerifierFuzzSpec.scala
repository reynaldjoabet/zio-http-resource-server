package resourceserver.service

import zio.*
import zio.test.*

import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.Curve
import resourceserver.config.dpop.DpopProofConfig
import resourceserver.model.{
  AccessRequirement,
  OAuthScope,
  RefusedRequest,
  ScopeToken,
  VerifiedRequest
}
import resourceserver.model.introspection.IntrospectionResponse
import resourceserver.repository.dpop.InMemoryUsedProofRepository
import resourceserver.service.dpop.DpopProofVerifier
import resourceserver.service.introspection.IntrospectionService
import resourceserver.service.introspection.IntrospectionServiceSpec.config as introspection
import resourceserver.service.token.AccessTokenVerifier
import resourceserver.testkit.TestCredentials.*

/**
  * Property-based fuzzing of the request verifier. Instead of one named attack at a time, it
  * generates hundreds of random and changed tokens and proofs for each test and checks one
  * invariant: a request is authorized only when it is a correctly signed, bound, fresh, in-scope
  * token with its matching proof. Everything else is refused, and nothing makes the verifier fail
  * with a defect.
  *
  * This covers shapes of input that no hand-written list would think of. It runs against the real
  * [[RequestVerifier]] with a fixed clock, so it is fast and needs no server or database.
  */
object RequestVerifierFuzzSpec extends ZIOSpecDefault {

  private val read = OAuthScope(ScopeToken("accounts:read"))

  private def verify(
      authorization: List[String],
      proofs: List[String]
  ): IO[RefusedRequest, VerifiedRequest] =
    ZIO.scoped(for {
      _                           <- TestClock.setTime(now)
      inMemoryUsedProofRepository <- InMemoryUsedProofRepository.make
      revocation                  <- IntrospectionService.scoped(
                      _ => ZIO.succeed(IntrospectionResponse(active = true)),
                      introspection
                    )
      accessTokenVerifier <- AccessTokenVerifier.make(config, signingKeys)
      requestVerifier      =
        RequestVerifier(
          accessTokenVerifier,
          DpopProofVerifier(DpopProofConfig(), nonceService, inMemoryUsedProofRepository),
          revocation
        )
      verified <- requestVerifier.verify(authorization, proofs, request, AccessRequirement(read))
    } yield verified)

  /**
    * True only when the verifier authorized the request. A defect would fail the test instead.
    */
  private def authorized(authorization: List[String], proofs: List[String]): UIO[Boolean] =
    verify(authorization, proofs).either.map(_.isRight)

  private def dpop(token: String): List[String] = List(s"DPoP $token")

  private def freshKey = ECKeyGenerator(Curve.P_256).keyID("server").generate

  // base64url and a few plausible shapes of junk a fuzzer should throw at a JWT reader
  private val base64Character =
    Gen.elements((('A' to 'Z') ++ ('a' to 'z') ++ ('0' to '9') ++ Seq('-', '_'))*)

  private val segment = Gen.stringN(24)(base64Character)

  private val junk: Gen[Any, String] = Gen.oneOf(
    Gen.asciiString,
    Gen.const(""),
    Gen.stringN(4096)(base64Character),
    (segment <*> segment <*> segment).map((a, b, c) => s"$a.$b.$c"),
    (segment <*> segment).map((a, b) => s"$a.$b")
  )

  /**
    * Changes one character of a string, guaranteed to differ.
    */
  private def flipCharacter(text: String, at: Int): String = {
    val i = Math.floorMod(at, text.length)
    text.updated(i, if (text(i) == 'A') 'B' else 'A')
  }

  /**
    * One character of a JWT changed, in its header, claims or signature. Not the last character of
    * the signature: some of its bits count for nothing, so the signature could stay the same.
    */
  private def tampered(jwt: String): Gen[Any, String] =
    Gen
      .int(0, jwt.length - 2)
      .filter(jwt.charAt(_) != '.')
      .map(flipCharacter(jwt, _))

  /**
    * JSON of any kind, which is never what a claim or a header should have.
    */
  private val json: Gen[Any, String] = Gen.oneOf(
    Gen.elements("null", "true", "{}", "[]", "[null]", "-1", "1e999", "\"\"", "\"\\u0000\""),
    Gen.double.map(_.toString),
    Gen.stringN(43)(base64Character).map(text => s"\"$text\""),
    Gen.int(1, 300).map(depth => "[" * depth + "]" * depth)
  )

  def spec = suite("RequestVerifier (fuzzing)")(
    test(
      "a valid token with its matching proof is authorized (the baseline the rest deviates from)"
    ) {
      val valid = token()
      authorized(dpop(valid), List(proof(valid))).map(ok => assertTrue(ok))
    },
    test("random junk in place of the token or the proof is never authorized, and never crashes") {
      val valid = token()
      check(junk, Gen.int(0, 2)) { (text, count) =>
        for {
          asToken <- authorized(dpop(text), List(proof(valid)))
          asProof <- authorized(dpop(valid), List.fill(count)(text))
        } yield assertTrue(!asToken, !asProof)
      }
    },
    test("a token with one character changed is never authorized, with a proof that fits it") {
      check(tampered(token()))(broken =>
        authorized(dpop(broken), List(proof(broken))).map(ok => assertTrue(!ok))
      )
    },
    test("a proof with one character changed is never authorized") {
      val valid = token()
      check(tampered(proof(valid)))(broken =>
        authorized(dpop(valid), List(broken)).map(ok => assertTrue(!ok))
      )
    },
    test(
      "a signed proof with any JSON in one of its parts is never authorized, and never crashes"
    ) {
      val valid = token()
      check(Gen.elements("ath", "htm", "htu", "nonce"), Gen.elements("typ", "alg", "jwk"), json) {
        (claim, header, value) =>
          for {
            inClaim <- authorized(
                         dpop(valid),
                         List(proof(valid, claims = _.updated(claim, value)))
                       )
            inHeader <- authorized(
                          dpop(valid),
                          List(proof(valid, header = _.updated(header, value)))
                        )
          } yield assertTrue(!inClaim, !inHeader)
      }
    },
    test("a signed token with any JSON in one of its parts is never authorized, and never crashes") {
      check(Gen.elements("iss", "aud", "cnf", "scope"), Gen.elements("typ", "alg"), json) {
        (claim, header, value) =>
          val badClaim  = token(claims = _.updated(claim, value))
          val badHeader = token(header = _.updated(header, value))
          for {
            inClaim  <- authorized(dpop(badClaim), List(proof(badClaim)))
            inHeader <- authorized(dpop(badHeader), List(proof(badHeader)))
          } yield assertTrue(!inClaim, !inHeader)
      }
    },
    test("a token signed by any key other than the authorization server's is never authorized") {
      check(Gen.asciiString, Gen.asciiString) { (subject, scope) =>
        val forged = token(
          claims = _ ++ Map(
            "sub"   -> s"\"${subject.filter(_.isLetterOrDigit)}\"",
            "scope" -> s"\"$scope\""
          ),
          sign = withES256(freshKey)
        )
        authorized(dpop(forged), List(proof(forged))).map(ok => assertTrue(!ok))
      }
    },
    test("for a valid token, a proof broken in any one dimension is never authorized") {
      val valid                         = token()
      val forgedProof: Gen[Any, String] = Gen.oneOf(
        Gen
          .stringN(43)(base64Character)
          .map(bad => proof(valid, claims = _.updated("ath", s"\"$bad\""))),
        Gen
          .stringN(28)(base64Character)
          .map(bad => proof(valid, claims = _.updated("nonce", s"\"$bad\""))),
        Gen
          .alphaNumericStringBounded(3, 12)
          .map(host => proof(valid, claims = _.updated("htu", s"\"https://$host.example/x\""))),
        Gen.const(proof(valid, sign = withES256(freshKey))),
        Gen.const {
          val attacker = freshKey
          proof(
            valid,
            header = _.updated("jwk", attacker.toPublicJWK.toJSONString),
            sign = withES256(attacker)
          )
        }
      )
      check(forgedProof)(bad => authorized(dpop(valid), List(bad)).map(ok => assertTrue(!ok)))
    }
  ) @@ TestAspect.samples(200) @@ TestAspect.silentLogging @@ TestAspect.timeout(120.seconds)

}
