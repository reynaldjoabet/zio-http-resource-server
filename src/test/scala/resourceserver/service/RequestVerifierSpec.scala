package resourceserver.service

import java.util.concurrent.TimeUnit.MINUTES

import zio.*
import zio.json.JsonDecoder
import zio.test.*

import resourceserver.client.introspection.IntrospectionClient
import resourceserver.config.dpop.*
import resourceserver.model.{
  AccessRequirement,
  NonNegativeDuration,
  OAuthScope,
  RawClaims,
  RefusedRequest,
  ScopeToken,
  UnreadMember,
  VerifiedRequest
}
import resourceserver.model.error.{AccessTokenError, AuthError, DpopProofError}
import resourceserver.model.error.AuthDependency
import resourceserver.model.introspection.{IntrospectionConfirmation, IntrospectionResponse}
import resourceserver.model.jose.NumericDate
import resourceserver.model.token.{Acr, AuthenticationRequirements, TokenClaimsPolicy}
import resourceserver.repository.dpop.*
import resourceserver.service.dpop.*
import resourceserver.service.introspection.IntrospectionService
import resourceserver.service.introspection.IntrospectionServiceSpec.config as introspection
import resourceserver.service.token.AccessTokenVerifier
import resourceserver.testkit.TestCredentials.*

object RequestVerifierSpec extends ZIOSpecDefault {

  private val read = OAuthScope(ScopeToken("accounts:read"))

  private def verify(
      authorization: List[String],
      proofs: List[String],
      requirement: AccessRequirement = AccessRequirement(read),
      ask: IO[IntrospectionClient.Failure, IntrospectionResponse] =
        ZIO.succeed(IntrospectionResponse(active = true)),
      policy: TokenClaimsPolicy = TokenClaimsPolicy.Strict
  ): IO[AuthError, VerifiedRequest] =
    decide(authorization, proofs, requirement, ask, policy).mapError(_.error)

  private def decide(
      authorization: List[String],
      proofs: List[String],
      requirement: AccessRequirement = AccessRequirement(read),
      ask: IO[IntrospectionClient.Failure, IntrospectionResponse] =
        ZIO.succeed(IntrospectionResponse(active = true)),
      policy: TokenClaimsPolicy = TokenClaimsPolicy.Strict
  ): IO[RefusedRequest, VerifiedRequest] =
    ZIO.scoped(for {
      _                           <- TestClock.setTime(now)
      inMemoryUsedProofRepository <- InMemoryUsedProofRepository.make
      revocation                  <- IntrospectionService.scoped(_ => ask, introspection, policy)
      accessTokenVerifier         <- AccessTokenVerifier.make(config, signingKeys)
      requestVerifier              =
        RequestVerifier(
          accessTokenVerifier,
          DpopProofVerifier(DpopProofConfig(), nonceService, inMemoryUsedProofRepository),
          revocation,
          policy
        )
      verified <- requestVerifier.verify(authorization, proofs, request, requirement)
    } yield verified)

  private def refuses(
      name: String,
      authError: AuthError
  )(authorization: => List[String], requiredScope: OAuthScope = read) =
    test(s"refuses $name") {
      verify(authorization, List(proof(token())), AccessRequirement(requiredScope)).either.map(
        verificationResult => assertTrue(verificationResult == Left(authError))
      )
    }

  /**
    * With a proof that fits the token, so that only the token is wrong.
    */
  private def refusesBinding(name: String)(cnf: Option[String]) =
    test(s"refuses a token $name") {
      val changed = token(claims = claims => cnf.fold(claims - "cnf")(claims.updated("cnf", _)))
      verify(List(s"DPoP $changed"), List(proof(changed))).either
        .map(verificationResult =>
          assertTrue(
            verificationResult == Left(
              AuthError.InvalidToken(AccessTokenError.UnsupportedSenderConstraint)
            )
          )
        )
    }

  private val fiveMinutes = NonNegativeDuration(5, MINUTES)

  /**
    * For a route that needs this login, with a valid token that has these claims about it.
    */
  private def login(
      authenticationRequirements: AuthenticationRequirements,
      claims: (String, String)*
  ) = {
    val changed = token(claims = _ ++ claims)
    verify(
      List(s"DPoP $changed"),
      List(proof(changed)),
      AccessRequirement(read, Some(authenticationRequirements))
    ).either
  }

  private def secondsAgo(seconds: Long): (String, String) =
    "auth_time" -> (now.getEpochSecond - seconds).toString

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
    refuses("a request without credentials", AuthError.MissingOrUnsupportedCredentials)(Nil),
    refuses("another scheme", AuthError.MissingOrUnsupportedCredentials)(List("Basic YTpi")),
    refuses(
      "a bound token that is sent as Bearer",
      AuthError.InvalidToken(AccessTokenError.BearerSchemeNotAllowed)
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
      ).either.map(verificationResult =>
        assertTrue(verificationResult == Left(AuthError.InvalidToken(AccessTokenError.Inactive)))
      )
    },
    test("refuses every token when the authorization server cannot be asked") {
      val valid = token()
      verify(
        List(s"DPoP $valid"),
        List(proof(valid)),
        ask = ZIO.fail(IntrospectionClient.Failure.UnexpectedStatus(500))
      ).either.map(verificationResult =>
        assertTrue(
          verificationResult == Left(AuthError.DependencyUnavailable(AuthDependency.Introspection))
        )
      )
    },
    test("does not ask about a token whose sender has not proved to have the key") {
      for {
        asked              <- Ref.make(0)
        verificationResult <- verify(
                                List(s"DPoP ${token()}"),
                                Nil,
                                ask = asked.update(_ + 1).as(IntrospectionResponse(active = true))
                              ).either
        count <- asked.get
      } yield assertTrue(verificationResult.isLeft, count == 0)
    },
    test("refuses a request without a proof") {
      verify(List(s"DPoP ${token()}"), Nil).either
        .map(verificationResult =>
          assertTrue(verificationResult == Left(AuthError.InvalidDpopProof(DpopProofError.Missing)))
        )
    },
    test("refuses a scope that the token does not have, or not completely") {
      val valid = token()
      val more  = OAuthScope(ScopeToken("accounts:read"), ScopeToken("payments:write"))
      verify(List(s"DPoP $valid"), List(proof(valid)), AccessRequirement(more)).either
        .map(verificationResult =>
          assertTrue(verificationResult == Left(AuthError.InsufficientScope(more)))
        )
    },
    test("refuses a token without any scope, when one is needed") {
      val missing = token(claims = _ - "scope")
      val empty   = token(claims = _.updated("scope", "\"\""))
      for {
        missingResult <- verify(List(s"DPoP $missing"), List(proof(missing))).either
        emptyResult   <- verify(List(s"DPoP $empty"), List(proof(empty))).either
      } yield assertTrue(
        missingResult == Left(AuthError.InsufficientScope(read)),
        emptyResult == Left(AuthError.InsufficientScope(read))
      )
    },
    test("refuses a token that says more about what it allows, or who acts for the user") {
      ZIO
        .foreach(
          List(
            "authorization_details" -> """[{"type":"accounts","accounts":["1"]}]""",
            "authorization_details" -> "[]",
            "act"                   -> """{"sub":"service-1"}"""
          )
        ) { (name, value) =>
          val limited = token(claims = _.updated(name, value))
          verify(List(s"DPoP $limited"), List(proof(limited))).either.map(verificationResult =>
            assertTrue(
              verificationResult == Left(
                AuthError.InvalidToken(AccessTokenError.UnsupportedClaim(name))
              )
            )
          )
        }
        .map(_.reduce(_ && _))
    },
    test("refuses it also when only the authorization server says so") {
      val valid = token()
      ZIO
        .foreach(
          List(
            "authorization_details" ->
              IntrospectionResponse(active = true, authorizationDetails = Some(UnreadMember)),
            "act" -> IntrospectionResponse(active = true, act = Some(UnreadMember))
          )
        )((name, introspectionResponse) =>
          verify(
            List(s"DPoP $valid"),
            List(proof(valid)),
            ask = ZIO.succeed(introspectionResponse)
          ).either
            .map(verificationResult =>
              assertTrue(
                verificationResult == Left(
                  AuthError.InvalidToken(AccessTokenError.UnsupportedClaim(name))
                )
              )
            )
        )
        .map(_.reduce(_ && _))
    },
    test("says whose token was refused, but only when the token itself is valid") {
      val valid                                       = token()
      val forged                                      = token(sign = withES256(otherKey))
      val old                                         = token(claims = _.updated("exp", (now.getEpochSecond - 60).toString))
      def sender(token: String, proofs: List[String]) =
        decide(List(s"DPoP $token"), proofs).flip.map(_.claims.map(_.sub: String))
      for {
        stolen <- sender(valid, Nil)
        fake   <- sender(forged, List(proof(forged)))
        late   <- sender(old, List(proof(old)))
      } yield assertTrue(stolen.contains("user-1"), fake.isEmpty, late.isEmpty)
    },
    test("a route can need a login of just before") {
      val authenticationRequirements = AuthenticationRequirements(fiveMinutes)
      for {
        fresh    <- login(authenticationRequirements, secondsAgo(300))
        old      <- login(authenticationRequirements, secondsAgo(301))
        without  <- login(authenticationRequirements)
        withName <- login(authenticationRequirements, "acr" -> "\"1\"")
      } yield assertTrue(
        fresh.isRight,
        old == Left(AuthError.InsufficientUserAuthentication(authenticationRequirements)),
        without == Left(AuthError.InsufficientUserAuthentication(authenticationRequirements)),
        // Keycloak gives this to a program without a user as well
        withName == Left(AuthError.InsufficientUserAuthentication(authenticationRequirements))
      )
    },
    test("a route can need one of several ways to log in, and that it was just before") {
      val authenticationRequirements =
        AuthenticationRequirements(fiveMinutes, List(Acr("passkey"), Acr("otp")))
      for {
        first  <- login(authenticationRequirements, secondsAgo(1), "acr" -> "\"passkey\"")
        second <- login(authenticationRequirements, secondsAgo(1), "acr" -> "\"otp\"")
        other  <- login(authenticationRequirements, secondsAgo(1), "acr" -> "\"password\"")
        both   <- login(authenticationRequirements, secondsAgo(1), "acr" -> "\"passkey otp\"")
        none   <- login(authenticationRequirements, secondsAgo(1))
        old    <- login(authenticationRequirements, secondsAgo(301), "acr" -> "\"passkey\"")
      } yield assertTrue(
        first.isRight,
        second.isRight,
        List(other, both, none, old).forall(
          _ == Left(AuthError.InsufficientUserAuthentication(authenticationRequirements))
        )
      )
    },
    test("an old login is enough for a route that does not ask for one") {
      val old = token(claims = _ + secondsAgo(1_000_000))
      verify(List(s"DPoP $old"), List(proof(old))).as(assertCompletes)
    },
    test("decodes custom JWT and introspection claims and supports opt-in authorization_details") {
      final case class Custom(tenant: String, authorization_details: List[String])
          derives CanEqual,
            JsonDecoder
      final case class Introspected(org: String) derives CanEqual, JsonDecoder
      val customToken = token(claims =
        _ ++ Map(
          "tenant"                -> "\"acme\"",
          "authorization_details" -> """["account:1"]"""
        )
      )
      val introspectionBody = """{"active":true,"org":"org-9","authorization_details":["a"]}"""
      val response          = IntrospectionResponse(
        active = true,
        authorizationDetails = Some(UnreadMember),
        rawClaims = RawClaims.of(introspectionBody.getBytes("UTF-8"))
      )
      verify(
        List(s"DPoP $customToken"),
        List(proof(customToken)),
        ask = ZIO.succeed(response),
        policy = TokenClaimsPolicy(allowAuthorizationDetails = true)
      ).map(verified =>
        assertTrue(
          verified.claims.decodeTokenClaims[Custom] == Right(Custom("acme", List("account:1"))),
          verified.claims.decodeIntrospectionClaims[Introspected] == Right(Introspected("org-9"))
        )
      )
    },
    test("A6/A8: cross-checks optional introspection fields against the verified JWT claims") {
      val valid                                = token()
      def ask(response: IntrospectionResponse) =
        verify(List(s"DPoP $valid"), List(proof(valid)), ask = ZIO.succeed(response)).either
      val consistent = IntrospectionResponse(
        active = true,
        scope = Some("accounts:read accounts:write"),
        clientId = Some("client-1"),
        tokenType = Some("DPoP"),
        exp = Some(NumericDate(now.plusSeconds(300))),
        sub = Some("user-1"),
        iss = Some("https://as.example"),
        jti = Some("token-1"),
        cnf = Some(IntrospectionConfirmation(jkt = Some(thumbprint(clientKey))))
      )
      for {
        ok              <- ask(consistent)
        bearerDowngrade <-
          ask(consistent.copy(tokenType = Some("Bearer")))
        wrongKey <-
          ask(
            consistent.copy(cnf = Some(IntrospectionConfirmation(jkt = Some(thumbprint(otherKey)))))
          )
        certBinding <-
          ask(
            consistent.copy(cnf =
              Some(
                IntrospectionConfirmation(
                  jkt = Some(thumbprint(clientKey)),
                  x5tS256 = Some("a" * 43)
                )
              )
            )
          )
        wrongIssuer <-
          ask(consistent.copy(iss = Some("https://evil.example")))
        wrongSubject <-
          ask(consistent.copy(sub = Some("victim")))
        wrongClient <-
          ask(consistent.copy(clientId = Some("other-client")))
        wrongJti <-
          ask(consistent.copy(jti = Some("other-jti")))
        expired <-
          ask(consistent.copy(exp = Some(NumericDate(now.minusSeconds(11)))))
        downgradedScope <-
          ask(consistent.copy(scope = Some("other:read")))
      } yield assertTrue(
        ok.isRight,
        bearerDowngrade == Left(
          AuthError.InvalidToken(AccessTokenError.UnsupportedSenderConstraint)
        ),
        wrongKey == Left(AuthError.InvalidToken(AccessTokenError.KeyBindingMismatch)),
        certBinding == Left(AuthError.InvalidToken(AccessTokenError.KeyBindingMismatch)),
        wrongIssuer == Left(AuthError.InvalidToken(AccessTokenError.WrongIssuer)),
        wrongSubject == Left(AuthError.InvalidToken(AccessTokenError.IntrospectionClaimMismatch)),
        wrongClient == Left(AuthError.InvalidToken(AccessTokenError.IntrospectionClaimMismatch)),
        wrongJti == Left(AuthError.InvalidToken(AccessTokenError.IntrospectionClaimMismatch)),
        expired == Left(AuthError.InvalidToken(AccessTokenError.Expired)),
        downgradedScope == Left(AuthError.InsufficientScope(read))
      )
    }
  )

}
