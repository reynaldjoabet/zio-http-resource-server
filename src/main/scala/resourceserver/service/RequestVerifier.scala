package resourceserver.service

import java.time.Instant

import zio.{Clock, IO, URLayer, ZIO, ZLayer}

import resourceserver.model.{AccessRequirement, AuthScheme, RefusedRequest, Scope, VerifiedRequest}
import resourceserver.model.dpop.ReceivedRequest
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.introspection.IntrospectionResponse
import resourceserver.model.jose.JwkThumbprint
import resourceserver.model.token.{
  AccessToken,
  AccessTokenClaims,
  AuthenticationRequirements,
  SenderConstraint,
  Token68,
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
    * @param required
    *   what the token needs
    */
  def verify(
      authorizationHeaders: List[String],
      proofHeaders: List[String],
      receivedRequest: ReceivedRequest,
      required: AccessRequirement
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
        required: AccessRequirement
    ): IO[RefusedRequest, VerifiedRequest] =
      ZIO
        .fromEither(readAccessToken(authorizationHeaders))
        .mapError(RefusedRequest(_, None))
        .flatMap { token =>
          tokenVerifier.verify(token).mapError(RefusedRequest(_, None)).flatMap { claims =>
            checkAccess(token, claims, proofHeaders, receivedRequest, required)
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
        required: AccessRequirement
    ): IO[AuthError, VerifiedRequest] =
      for {
        key <- ZIO.fromEither(boundKey(accessTokenClaims))
        _   <- ZIO
               .fromEither(
                 UnsupportedClaims.requireAbsent(
                   accessTokenClaims.authorizationDetails,
                   accessTokenClaims.act,
                   policy
                 )
               )
               .mapError(AuthError.InvalidToken(_))
        nextNonce <- proofVerifier.verify(proofHeaders, receivedRequest, accessToken, key)
        // After the proof, so that only the holder of the key makes us ask the authorization server
        introspectionResponse <-
          introspectionService.check(accessToken, fresh = required.freshRevocationCheck)
        _ <- ZIO.fromEither(
               checkIntrospectionConsistency(accessTokenClaims, key, introspectionResponse)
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
               .fail(AuthError.InsufficientScope(required.scope))
               .unless(
                 accessTokenClaims.scope.exists(_.includes(required.scope)) &&
                   introspectionResponse.scope
                     .forall(raw => Scope.either(raw).exists(_.includes(required.scope)))
               )
        _ <- required.login match {
               case None        => ZIO.unit
               case Some(login) =>
                 Clock.instant.flatMap(now =>
                   ZIO
                     .fail(AuthError.InsufficientUserAuthentication(login))
                     .unless(meetsLoginRequirements(accessTokenClaims, login, now))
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
    private def checkIntrospectionConsistency(
        claims: AccessTokenClaims,
        boundKey: JwkThumbprint,
        introspection: IntrospectionResponse
    ): Either[AuthError, Unit] =
      for {
        _ <- Either.cond(
               introspection.tokenType.forall(_.equalsIgnoreCase(AuthScheme.DPoP)),
               (),
               AuthError.InvalidToken(AccessTokenError.NotBoundToDpopKey)
             )
        _ <- Either.cond(
               introspection.cnf.forall(c => c.x5tS256.isEmpty && c.jkt.contains(boundKey: String)),
               (),
               AuthError.InvalidToken(AccessTokenError.BoundToOtherKey)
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
               AuthError.InvalidToken(AccessTokenError.Revoked)
             )
      } yield ()

    private def meetsLoginRequirements(
        accessTokenClaims: AccessTokenClaims,
        login: AuthenticationRequirements,
        now: Instant
    ): Boolean =
      accessTokenClaims.authTime.exists(authenticatedAt =>
        !now.isAfter(authenticatedAt.plusNanos(login.maxAge.toNanos))
      ) &&
        (login.acrValues.isEmpty ||
          accessTokenClaims.acr.exists(tokenAcr =>
            login.acrValues.exists(allowedAcr => (allowedAcr: String) == tokenAcr)
          ))

    private def readAccessToken(
        authorizationHeaders: List[String]
    ): Either[AuthError, AccessToken] =
      authorizationHeaders match {
        case Nil           => Left(AuthError.NoCredentials)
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
                .refineEither[Token68]
                .flatMap(AccessToken.either)
                .left
                .map(_ => AuthError.InvalidRequest)
            case Right(scheme) if scheme.sameAs(AuthScheme.Bearer) =>
              Left(AuthError.InvalidToken(AccessTokenError.SentAsBearer))
            case Right(_) => Left(AuthError.NoCredentials)
          }
        case _ => Left(AuthError.InvalidRequest)
      }

    private def boundKey(accessTokenClaims: AccessTokenClaims): Either[AuthError, JwkThumbprint] =
      accessTokenClaims.cnf.map(_.senderConstraint) match {
        case Some(SenderConstraint.Dpop(key)) => Right(key)
        case None | Some(SenderConstraint.Certificate(_)) |
            Some(SenderConstraint.DpopAndCertificate(_, _)) | Some(SenderConstraint.Other) =>
          Left(AuthError.InvalidToken(AccessTokenError.NotBoundToDpopKey))
      }

  }

}
