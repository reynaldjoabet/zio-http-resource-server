package resourceserver.service.token

import java.time.Instant

import zio.{Clock, IO, URLayer, ZIO, ZLayer}

import resourceserver.config.token.AccessTokenConfig
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.jose.{JwtType, SignedJwt}
import resourceserver.model.token.{AccessToken, AccessTokenClaims}
import resourceserver.repository.keys.SigningKeyRepository

/**
  * Checks an access token that is a JWT, as RFC 9068 section 4 says.
  *
  * It does not check whether the token was revoked, nor who sent it:
  * [[resourceserver.service.RequestVerifier]] does.
  */
trait AccessTokenVerifier {
  def verify(accessToken: AccessToken): IO[AuthError, AccessTokenClaims]
}

object AccessTokenVerifier {

  def apply(
      accessTokenConfig: AccessTokenConfig,
      signingKeys: SigningKeyRepository
  ): AccessTokenVerifier =
    LiveAccessTokenVerifier(accessTokenConfig, signingKeys)

  val layer: URLayer[AccessTokenConfig & SigningKeyRepository, AccessTokenVerifier] =
    ZLayer.fromFunction(AccessTokenVerifier(_, _))

  private final class LiveAccessTokenVerifier(
      config: AccessTokenConfig,
      signingKeys: SigningKeyRepository
  ) extends AccessTokenVerifier {

    def verify(accessToken: AccessToken): IO[AuthError, AccessTokenClaims] =
      for {
        message           <- ZIO.fromEither(read(accessToken)).mapError(AuthError.InvalidToken(_))
        found             <- signingKeys.find(message.keyId)
        now               <- Clock.instant
        suitable           = found.filter(message.canBeSignedBy)
        accessTokenClaims <-
          ZIO
            .fromEither(for {
              _                 <- require(suitable.nonEmpty, AccessTokenError.UnknownKey)
              _                 <- require(suitable.exists(message.isSignedBy), AccessTokenError.BadSignature)
              accessTokenClaims <-
                message.claims[AccessTokenClaims].left.map(AccessTokenError.InvalidClaims(_))
              _ <- checkClaims(accessTokenClaims, now)
            } yield accessTokenClaims)
            .mapError(AuthError.InvalidToken(_))
      } yield accessTokenClaims

    private def read(accessToken: AccessToken): Either[AccessTokenError, SignedJwt] =
      for {
        message <- SignedJwt.read(accessToken.value).toRight(AccessTokenError.Malformed)
        _       <- require(message.hasType(JwtType.AccessToken), AccessTokenError.WrongType)
        _       <- require(message.algorithm.isDefined, AccessTokenError.AlgorithmNotAllowed)
      } yield message

    private def checkClaims(
        accessTokenClaims: AccessTokenClaims,
        now: Instant
    ): Either[AccessTokenError, Unit] = {
      val earliest = now.minusNanos(config.clockSkew.toNanos)
      val latest   = now.plusNanos(config.clockSkew.toNanos)
      for {
        _ <- require(accessTokenClaims.iss == config.issuer, AccessTokenError.WrongIssuer)
        _ <-
          require(accessTokenClaims.aud.contains(config.audience), AccessTokenError.WrongAudience)
        _ <- require(earliest.isBefore(accessTokenClaims.exp), AccessTokenError.Expired)
        _ <- require(
               (accessTokenClaims.iat :: accessTokenClaims.nbf.toList).forall(!_.isAfter(latest)),
               AccessTokenError.NotYetValid
             )
      } yield ()
    }

    private def require(
        valid: Boolean,
        accessTokenError: => AccessTokenError
    ): Either[AccessTokenError, Unit] =
      Either.cond(valid, (), accessTokenError)

  }

}
