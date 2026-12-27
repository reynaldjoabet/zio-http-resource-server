package resourceserver.service

import zio.{IO, URLayer, ZIO, ZLayer}

import resourceserver.model.{AuthScheme, Scope, VerifiedRequest}
import resourceserver.model.dpop.ReceivedRequest
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.jose.JwkThumbprint
import resourceserver.model.token.{AccessToken, AccessTokenClaims, SenderConstraint, Token68}
import resourceserver.service.dpop.DpopProofVerifier
import resourceserver.service.introspection.RevocationService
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
    * @param requiredScope
    *   the scope that the token needs
    */
  def verify(
      authorizationHeaders: List[String],
      proofHeaders: List[String],
      request: ReceivedRequest,
      requiredScope: Option[Scope]
  ): IO[AuthError, VerifiedRequest]

}

object RequestVerifier {

  def apply(
      tokenVerifier: AccessTokenVerifier,
      proofVerifier: DpopProofVerifier,
      revocationService: RevocationService
  ): RequestVerifier = LiveRequestVerifier(tokenVerifier, proofVerifier, revocationService)

  val layer: URLayer[
    AccessTokenVerifier & DpopProofVerifier & RevocationService,
    RequestVerifier
  ] = ZLayer.fromFunction(RequestVerifier(_, _, _))

  private final class LiveRequestVerifier(
      tokenVerifier: AccessTokenVerifier,
      proofVerifier: DpopProofVerifier,
      revocationService: RevocationService
  ) extends RequestVerifier {

    def verify(
        authorizationHeaders: List[String],
        proofHeaders: List[String],
        request: ReceivedRequest,
        requiredScope: Option[Scope]
    ): IO[AuthError, VerifiedRequest] =
      for {
        token     <- ZIO.fromEither(accessToken(authorizationHeaders))
        claims    <- tokenVerifier.verify(token)
        key       <- ZIO.fromEither(boundKey(claims))
        nextNonce <- proofVerifier.verify(proofHeaders, request, token, key)
        // After the proof, so that only the holder of the key makes us ask the authorization server
        _ <- revocationService.check(token)
        _ <- ZIO.foreachDiscard(requiredScope)(scope =>
               ZIO
                 .fail(AuthError.InsufficientScope(scope))
                 .unless(claims.scope.exists(_.includes(scope)))
             )
      } yield VerifiedRequest(claims, nextNonce)

    private def accessToken(authorizationHeaders: List[String]): Either[AuthError, AccessToken] =
      authorizationHeaders match {
        case Nil           => Left(AuthError.NoCredentials)
        case header :: Nil =>
          val (name, rest) = header.span(_ != ' ')
          AuthScheme.either(name) match {
            case Left(_)                                         => Left(AuthError.InvalidRequest)
            case Right(scheme) if scheme.sameAs(AuthScheme.DPoP) =>
              rest
                .dropWhile(_ == ' ')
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

    private def boundKey(claims: AccessTokenClaims): Either[AuthError, JwkThumbprint] =
      claims.cnf.map(_.senderConstraint) match {
        case Some(SenderConstraint.Dpop(key)) => Right(key)
        case None | Some(SenderConstraint.Certificate(_)) |
            Some(SenderConstraint.DpopAndCertificate(_, _)) | Some(SenderConstraint.Other) =>
          Left(AuthError.InvalidToken(AccessTokenError.NotBoundToDpopKey))
      }

  }

}
