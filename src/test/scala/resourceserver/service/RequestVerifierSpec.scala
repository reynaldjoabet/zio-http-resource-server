package resourceserver.service

import zio.*
import zio.test.*

import resourceserver.client.introspection.IntrospectionClient
import resourceserver.config.dpop.*
import resourceserver.model.{Scope, ScopeToken, VerifiedRequest}
import resourceserver.model.dpop.*
import resourceserver.model.error.AuthError
import resourceserver.model.introspection.IntrospectionResponse
import resourceserver.model.token.TokenProblem
import resourceserver.repository.dpop.*
import resourceserver.service.dpop.*
import resourceserver.service.introspection.RevocationService
import resourceserver.service.introspection.RevocationServiceSpec.config as introspection
import resourceserver.service.token.AccessTokenVerifier
import resourceserver.testkit.TestCredentials.*

object RequestVerifierSpec extends ZIOSpecDefault {

  private val read = Scope(ScopeToken("accounts:read"))

  private def verify(
      authorization: List[String],
      proofs: List[String],
      required: Option[Scope] = Some(read),
      ask: IO[IntrospectionClient.Failure, IntrospectionResponse] =
        ZIO.succeed(IntrospectionResponse(active = true))
  ): IO[AuthError, VerifiedRequest] =
    ZIO.scoped(for {
      _          <- TestClock.setTime(now)
      used       <- InMemoryUsedProofRepository.make
      revocation <- RevocationService.scoped(_ => ask, introspection)
      verifier    = RequestVerifier(
                   AccessTokenVerifier(config, signingKeys),
                   DpopProofVerifier(DpopProofConfig(), nonceService, used),
                   revocation
                 )
      verified <- verifier.verify(authorization, proofs, target, required)
    } yield verified)

  private def refuses(
      name: String,
      error: AuthError
  )(authorization: => List[String], required: Scope = read) =
    test(s"refuses $name") {
      verify(authorization, List(proof(token())), Some(required)).either.map(found =>
        assertTrue(found == Left(error))
      )
    }

  /**
    * With a proof that fits the token, so that only the token is wrong.
    */
  private def refusesBinding(name: String)(cnf: Option[String]) =
    test(s"refuses a token $name") {
      val changed = token(claims = claims => cnf.fold(claims - "cnf")(claims.updated("cnf", _)))
      verify(List(s"DPoP $changed"), List(proof(changed))).either
        .map(found =>
          assertTrue(found == Left(AuthError.InvalidToken(TokenProblem.NotBoundToDpopKey)))
        )
    }

  def spec = suite("RequestVerifier")(
    test(
      "accepts a token with its proof, whatever the case of the scheme and the number of spaces"
    ) {
      val valid = token()
      ZIO
        .foreachDiscard(List("DPoP ", "dpop ", "DPoP   "))(start =>
          verify(List(start + valid), List(proof(valid)))
        )
        .as(assertCompletes)
    },
    refuses("a request without credentials", AuthError.NoCredentials)(Nil),
    refuses("another scheme", AuthError.NoCredentials)(List("Basic YTpi")),
    refuses(
      "a bound token that is sent as Bearer",
      AuthError.InvalidToken(TokenProblem.SentAsBearer)
    )(
      List(s"Bearer ${token()}")
    ),
    refuses("two Authorization headers", AuthError.InvalidRequest)(
      List(s"DPoP ${token()}", s"DPoP ${token()}")
    ),
    refuses("a scheme without a token", AuthError.InvalidRequest)(List("DPoP")),
    refuses("two tokens in one header", AuthError.InvalidRequest)(
      List(s"DPoP ${token()} ${token()}")
    ),
    refusesBinding("that is not bound")(None),
    refusesBinding("with an empty cnf")(Some("{}")),
    refusesBinding("bound to a key in a way we do not know")(Some("""{"kid":"a"}""")),
    refusesBinding("bound to a certificate")(Some(s"""{"x5t#S256":"${"a" * 43}"}""")),
    refusesBinding("bound to a key and a certificate")(
      Some(s"""{"jkt":"${thumbprint(clientKey)}","x5t#S256":"${"a" * 43}"}""")
    ),
    test("refuses a token that was revoked") {
      val valid = token()
      verify(
        List(s"DPoP $valid"),
        List(proof(valid)),
        ask = ZIO.succeed(IntrospectionResponse(active = false))
      ).either.map(found => assertTrue(found == Left(AuthError.InvalidToken(TokenProblem.Revoked))))
    },
    test("refuses every token when the authorization server cannot be asked") {
      val valid = token()
      verify(
        List(s"DPoP $valid"),
        List(proof(valid)),
        ask = ZIO.fail(IntrospectionClient.Failure.Refused(500))
      ).either.map(found => assertTrue(found == Left(AuthError.Unavailable("introspection"))))
    },
    test("does not ask about a token whose sender has not proved to have the key") {
      for {
        asked <- Ref.make(0)
        found <- verify(
                   List(s"DPoP ${token()}"),
                   Nil,
                   ask = asked.update(_ + 1).as(IntrospectionResponse(active = true))
                 ).either
        count <- asked.get
      } yield assertTrue(found.isLeft, count == 0)
    },
    test("refuses a request without a proof") {
      verify(List(s"DPoP ${token()}"), Nil).either
        .map(found => assertTrue(found == Left(AuthError.InvalidProof(ProofProblem.Missing))))
    },
    test("refuses a scope that the token does not have, or not completely") {
      val valid = token()
      val more  = Scope(ScopeToken("accounts:read"), ScopeToken("payments:write"))
      verify(List(s"DPoP $valid"), List(proof(valid)), Some(more)).either
        .map(found => assertTrue(found == Left(AuthError.InsufficientScope(more))))
    },
    test("refuses a token without any scope, when one is needed") {
      val none = token(claims = _ - "scope")
      verify(List(s"DPoP $none"), List(proof(none))).either
        .map(found => assertTrue(found == Left(AuthError.InsufficientScope(read))))
    }
  )

}
