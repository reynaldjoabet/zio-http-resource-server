package resourceserver.service

import java.time.Instant

import zio.{Clock, IO, URLayer, ZIO, ZLayer}

import resourceserver.model.{
  AccessRequirement,
  AuthScheme,
  OAuthScope,
  RefusedRequest,
  VerifiedRequest
}
import resourceserver.model.dpop.ReceivedRequest
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.introspection.IntrospectionResponse
import resourceserver.model.jose.JwkThumbprint
import resourceserver.model.token.{
  AccessToken,
  AccessTokenClaims,
  AuthenticationRequirements,
  HttpAuthToken68,
  SenderConstraint,
  TokenClaimsPolicy
}
import resourceserver.service.dpop.DpopProofVerifier
import resourceserver.service.introspection.IntrospectionService
import resourceserver.service.token.AccessTokenVerifier
import io.github.iltotore.iron.*

/**
  * Decides whether a request may use the API: it has a valid access token, and a DPoP proof with
  * the key that the token is bound to.
  *
  * The FAPI 2.0 Security Profile (section 5.3.4) requires tokens that are bound to their sender. So
  * a bearer token is always refused, and so is one bound to a client certificate, which is not
  * checked here. The same section asks to check that the token was not revoked.
  */
trait RequestVerifier {

  /**
    * @param authorizationHeaders
    *   the value of every `Authorization` header, as it was sent
    * @param proofHeaders
    *   the value of every `DPoP` header, as it was sent
    * @param requirement
    *   what the token needs
    */
  def verify(
      authorizationHeaders: List[String],
      proofHeaders: List[String],
      receivedRequest: ReceivedRequest,
      requirement: AccessRequirement
  ): IO[RefusedRequest, VerifiedRequest]

}

object RequestVerifier {

  def apply(
      tokenVerifier: AccessTokenVerifier,
      proofVerifier: DpopProofVerifier,
      introspectionService: IntrospectionService,
      policy: TokenClaimsPolicy = TokenClaimsPolicy.Strict
  ): RequestVerifier =
    LiveRequestVerifier(tokenVerifier, proofVerifier, introspectionService, policy)

  val layer: URLayer[
    AccessTokenVerifier & DpopProofVerifier & IntrospectionService & TokenClaimsPolicy,
    RequestVerifier
  ] = ZLayer.fromFunction(RequestVerifier(_, _, _, _))

  private final class LiveRequestVerifier(
      tokenVerifier: AccessTokenVerifier,
      proofVerifier: DpopProofVerifier,
      introspectionService: IntrospectionService,
      policy: TokenClaimsPolicy
  ) extends RequestVerifier {

    def verify(
        authorizationHeaders: List[String],
        proofHeaders: List[String],
        receivedRequest: ReceivedRequest,
        requirement: AccessRequirement
    ): IO[RefusedRequest, VerifiedRequest] =
      ZIO
        .fromEither(extractDpopAccessToken(authorizationHeaders))
        .mapError(RefusedRequest(_, None))
        .flatMap { token =>
          tokenVerifier.verify(token).mapError(RefusedRequest(_, None)).flatMap { claims =>
            checkAccess(token, claims, proofHeaders, receivedRequest, requirement)
              .mapError(RefusedRequest(_, Some(claims)))
          }
        }

    /**
      * What a valid token still needs. Gives the enriched claims and the nonce for the next
      * requests.
      */
    private def checkAccess(
        accessToken: AccessToken,
        accessTokenClaims: AccessTokenClaims,
        proofHeaders: List[String],
        receivedRequest: ReceivedRequest,
        requirement: AccessRequirement
    ): IO[AuthError, VerifiedRequest] =
      for {
        dpopKeyThumbprint <- ZIO.fromEither(extractDpopKeyThumbprint(accessTokenClaims))
        _                 <- ZIO
               .fromEither(
                 TokenClaimsPolicyValidator.validate(
                   accessTokenClaims.authorizationDetails,
                   accessTokenClaims.act,
                   policy
                 )
               )
               .mapError(AuthError.InvalidToken(_))
        nextNonce <-
          proofVerifier.verify(proofHeaders, receivedRequest, accessToken, dpopKeyThumbprint)
        // After the proof, so that only the holder of the key makes us ask the authorization server
        introspectionResponse <-
          introspectionService.introspect(
            accessToken,
            bypassCache = requirement.requireFreshIntrospection
          )
        _ <- ZIO.fromEither(
               checkIntrospectionMatchesToken(
                 accessTokenClaims,
                 dpopKeyThumbprint,
                 introspectionResponse
               )
             )
        _ <- introspectionResponse.exp match {
               case None      => ZIO.unit
               case Some(exp) =>
                 Clock.instant.flatMap(now =>
                   ZIO
                     .fail(AuthError.InvalidToken(AccessTokenError.Expired))
                     .unless(now.minusSeconds(10).isBefore(exp))
                 )
             }
        _ <- ZIO
               .fail(AuthError.InsufficientScope(requirement.scope))
               .unless(
                 accessTokenClaims.scope.exists(_.includes(requirement.scope)) &&
                   introspectionResponse.scope
                     .forall(raw => OAuthScope.either(raw).exists(_.includes(requirement.scope)))
               )
        _ <- requirement.authentication match {
               case None                 => ZIO.unit
               case Some(authentication) =>
                 Clock.instant.flatMap(now =>
                   ZIO
                     .fail(AuthError.InsufficientUserAuthentication(authentication))
                     .unless(
                       meetsAuthenticationRequirements(accessTokenClaims, authentication, now)
                     )
                 )
             }
      } yield VerifiedRequest(
        accessTokenClaims.withRawIntrospectionClaims(introspectionResponse.rawClaims),
        nextNonce
      )

    /**
      * Cross-checks optional claims returned by RFC 7662 token introspection against the verified
      * JWT claims to catch Bearer downgrades, sender-constraint mismatches, or token substitution.
      */
    private def checkIntrospectionMatchesToken(
        claims: AccessTokenClaims,
        dpopKeyThumbprint: JwkThumbprint,
        introspection: IntrospectionResponse
    ): Either[AuthError, Unit] =
      for {
        _ <- Either.cond(
               introspection.tokenType.forall(_.equalsIgnoreCase(AuthScheme.DPoP)),
               (),
               AuthError.InvalidToken(AccessTokenError.UnsupportedSenderConstraint)
             )
        _ <- Either.cond(
               introspection.cnf.forall(c =>
                 c.x5tS256.isEmpty && c.jkt.contains(dpopKeyThumbprint: String)
               ),
               (),
               AuthError.InvalidToken(AccessTokenError.KeyBindingMismatch)
             )
        _ <- Either.cond(
               introspection.iss.forall(_ == (claims.iss: String)),
               (),
               AuthError.InvalidToken(AccessTokenError.WrongIssuer)
             )
        _ <- Either.cond(
               introspection.sub.forall(_ == (claims.sub: String)) &&
                 introspection.clientId.forall(_ == (claims.clientId: String)) &&
                 introspection.jti.forall(_ == (claims.jti: String)),
               (),
               AuthError.InvalidToken(AccessTokenError.IntrospectionClaimMismatch)
             )
      } yield ()

    private def meetsAuthenticationRequirements(
        accessTokenClaims: AccessTokenClaims,
        authentication: AuthenticationRequirements,
        now: Instant
    ): Boolean =
      accessTokenClaims.authTime.exists(authenticatedAt =>
        !now.isAfter(authenticatedAt.plusNanos(authentication.maxAge.toNanos))
      ) &&
        (authentication.acrValues.isEmpty ||
          accessTokenClaims.acr.exists(tokenAcr =>
            authentication.acrValues.exists(allowedAcr => (allowedAcr: String) == tokenAcr)
          ))

    private def extractDpopAccessToken(
        authorizationHeaders: List[String]
    ): Either[AuthError, AccessToken] =
      authorizationHeaders match {
        case Nil           => Left(AuthError.MissingOrUnsupportedCredentials)
        case header :: Nil =>
          val space = header.indexOf(' ')
          val name  = if (space < 0) header else header.substring(0, space)
          AuthScheme.either(name) match {
            case Left(_)                                         => Left(AuthError.InvalidRequest)
            case Right(scheme) if scheme.sameAs(AuthScheme.DPoP) =>
              var start = if (space < 0) header.length else space + 1
              while (start < header.length && header.charAt(start) == ' ') start += 1
              header
                .substring(start)
                .refineEither[HttpAuthToken68]
                .flatMap(AccessToken.either)
                .left
                .map(_ => AuthError.InvalidRequest)
            case Right(scheme) if scheme.sameAs(AuthScheme.Bearer) =>
              Left(AuthError.InvalidToken(AccessTokenError.BearerSchemeNotAllowed))
            case Right(_) => Left(AuthError.MissingOrUnsupportedCredentials)
          }
        case _ => Left(AuthError.InvalidRequest)
      }

    private def extractDpopKeyThumbprint(
        accessTokenClaims: AccessTokenClaims
    ): Either[AuthError, JwkThumbprint] =
      accessTokenClaims.cnf.map(_.senderConstraint) match {
        case Some(SenderConstraint.Dpop(dpopKeyThumbprint)) => Right(dpopKeyThumbprint)
        case None | Some(SenderConstraint.Certificate(_)) |
            Some(SenderConstraint.DpopAndCertificate(_, _)) | Some(SenderConstraint.Other) =>
          Left(AuthError.InvalidToken(AccessTokenError.UnsupportedSenderConstraint))
      }

  }

}
