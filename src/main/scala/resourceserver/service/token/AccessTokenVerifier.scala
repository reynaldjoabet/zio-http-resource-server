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
              _                 <- check(suitable.nonEmpty, AccessTokenError.UnknownKey)
              _                 <- check(suitable.exists(message.isSignedBy), AccessTokenError.BadSignature)
              accessTokenClaims <-
                message.claims[AccessTokenClaims].left.map(AccessTokenError.InvalidClaims(_))
              _ <- checkClaims(accessTokenClaims, now)
            } yield accessTokenClaims)
            .mapError(AuthError.InvalidToken(_))
      } yield accessTokenClaims

    private def read(accessToken: AccessToken): Either[AccessTokenError, SignedJwt] =
      for {
        message <- SignedJwt.read(accessToken.value).toRight(AccessTokenError.Malformed)
        _       <- check(message.hasType(JwtType.AccessToken), AccessTokenError.WrongType)
        _       <- check(message.algorithm.isDefined, AccessTokenError.AlgorithmNotAllowed)
      } yield message

    private def checkClaims(
        accessTokenClaims: AccessTokenClaims,
        now: Instant
    ): Either[AccessTokenError, Unit] = {
      val earliest = now.minusNanos(config.clockSkew.toNanos)
      val latest   = now.plusNanos(config.clockSkew.toNanos)
      for {
        _ <- check(accessTokenClaims.iss == config.issuer, AccessTokenError.WrongIssuer)
        _ <- check(accessTokenClaims.aud.contains(config.audience), AccessTokenError.WrongAudience)
        _ <- check(earliest.isBefore(accessTokenClaims.exp), AccessTokenError.Expired)
        _ <- check(
               (accessTokenClaims.iat :: accessTokenClaims.nbf.toList).forall(!_.isAfter(latest)),
               AccessTokenError.NotYetValid
             )
      } yield ()
    }

    private def check(
        valid: Boolean,
        accessTokenError: => AccessTokenError
    ): Either[AccessTokenError, Unit] =
      Either.cond(valid, (), accessTokenError)

  }

}
