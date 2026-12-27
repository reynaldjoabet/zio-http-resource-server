package resourceserver.service.token

import java.time.Instant

import zio.{Clock, IO, URLayer, ZIO, ZLayer}

import resourceserver.config.token.AccessTokenConfig
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.jose.{JwtType, SignedMessage}
import resourceserver.model.token.{AccessToken, AccessTokenClaims}
import resourceserver.repository.keys.SigningKeyRepository

/**
  * Checks an access token that is a JWT, as RFC 9068 section 4 says.
  *
  * It does not check whether the token was revoked, nor who sent it:
  * [[resourceserver.service.RequestVerifier]] does.
  */
trait AccessTokenVerifier {
  def verify(token: AccessToken): IO[AuthError, AccessTokenClaims]
}

object AccessTokenVerifier {

  def apply(config: AccessTokenConfig, signingKeys: SigningKeyRepository): AccessTokenVerifier =
    LiveAccessTokenVerifier(config, signingKeys)

  val layer: URLayer[AccessTokenConfig & SigningKeyRepository, AccessTokenVerifier] =
    ZLayer.fromFunction(AccessTokenVerifier(_, _))

  private final class LiveAccessTokenVerifier(
      config: AccessTokenConfig,
      signingKeys: SigningKeyRepository
  ) extends AccessTokenVerifier {

    def verify(token: AccessToken): IO[AuthError, AccessTokenClaims] =
      for {
        message <- ZIO.fromEither(read(token)).mapError(AuthError.InvalidToken(_))
        found   <- signingKeys.find(message.keyId)
        now     <- Clock.instant
        suitable = found.filter(message.canBeSignedBy)
        claims  <-
          ZIO
            .fromEither(for {
              _      <- check(suitable.nonEmpty, AccessTokenError.UnknownKey)
              _      <- check(suitable.exists(message.isSignedBy), AccessTokenError.BadSignature)
              claims <-
                message.claims[AccessTokenClaims].left.map(AccessTokenError.InvalidClaims(_))
              _ <- checkClaims(claims, now)
            } yield claims)
            .mapError(AuthError.InvalidToken(_))
      } yield claims

    private def read(token: AccessToken): Either[AccessTokenError, SignedMessage] =
      for {
        message <- SignedMessage.read(token.value).toRight(AccessTokenError.Malformed)
        _       <- check(message.hasType(JwtType.AccessToken), AccessTokenError.WrongType)
        _       <- check(message.algorithm.isDefined, AccessTokenError.AlgorithmNotAllowed)
      } yield message

    private def checkClaims(
        claims: AccessTokenClaims,
        now: Instant
    ): Either[AccessTokenError, Unit] = {
      val earliest = now.minusNanos(config.clockSkew.toNanos)
      val latest   = now.plusNanos(config.clockSkew.toNanos)
      for {
        _ <- check(claims.iss == config.issuer, AccessTokenError.WrongIssuer)
        _ <- check(claims.aud.contains(config.audience), AccessTokenError.WrongAudience)
        _ <- check(earliest.isBefore(claims.exp), AccessTokenError.Expired)
        _ <- check(
               (claims.iat :: claims.nbf.toList).forall(!_.isAfter(latest)),
               AccessTokenError.NotYetValid
             )
      } yield ()
    }

    private def check(valid: Boolean, error: => AccessTokenError): Either[AccessTokenError, Unit] =
      Either.cond(valid, (), error)

  }

}
