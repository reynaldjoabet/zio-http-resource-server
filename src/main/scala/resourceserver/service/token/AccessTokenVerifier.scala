package resourceserver.service.token

import java.time.Instant

import zio.*

import resourceserver.config.token.AccessTokenConfig
import resourceserver.infra.CommonCacheCounter
import resourceserver.model.dpop.AccessTokenHash
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.jose.{JwtType, SignedJwt}
import resourceserver.model.token.{AccessToken, AccessTokenClaims}
import resourceserver.repository.keys.SigningKeyRepository
import com.github.benmanes.caffeine.cache.{Cache, Caffeine}
import com.nimbusds.jose.jwk.JWK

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

  /**
    * How many tokens it remembers, and for how long. A client uses its token for many requests.
    */
  private val RememberedTokens       = 10_000L
  private val RememberTime: Duration = 5.minutes

  def make(
      accessTokenConfig: AccessTokenConfig,
      signingKeys: SigningKeyRepository
  ): UIO[AccessTokenVerifier] =
    ZIO.succeed(
      LiveAccessTokenVerifier(
        accessTokenConfig,
        signingKeys,
        Caffeine
          .newBuilder()
          .maximumSize(RememberedTokens)
          .expireAfterWrite(RememberTime)
          .build[(AccessTokenHash, List[JWK]), AccessTokenClaims]()
      )
    )

  val layer: URLayer[AccessTokenConfig & SigningKeyRepository, AccessTokenVerifier] =
    ZLayer {
      for {
        accessTokenConfig   <- ZIO.service[AccessTokenConfig]
        signingKeys         <- ZIO.service[SigningKeyRepository]
        accessTokenVerifier <- make(accessTokenConfig, signingKeys)
      } yield accessTokenVerifier
    }

  private final class LiveAccessTokenVerifier(
      config: AccessTokenConfig,
      signingKeys: SigningKeyRepository,
      claimsCache: Cache[(AccessTokenHash, List[JWK]), AccessTokenClaims]
  ) extends AccessTokenVerifier {

    def verify(accessToken: AccessToken): IO[AuthError, AccessTokenClaims] =
      for {
        message     <- ZIO.fromEither(parseAccessToken(accessToken)).mapError(AuthError.InvalidToken(_))
        found       <- signingKeys.find(message.keyId)
        now         <- Clock.instant
        suitableKeys = found.filter(message.canBeSignedBy)
        _           <- ZIO
               .fail(AuthError.InvalidToken(AccessTokenError.UnknownKey))
               .when(suitableKeys.isEmpty)
        accessTokenClaims <- signedClaims(accessToken, message, suitableKeys)
                               .mapError(AuthError.InvalidToken(_))
        _ <- ZIO.fromEither(checkClaims(accessTokenClaims, now)).mapError(AuthError.InvalidToken(_))
      } yield accessTokenClaims

    /**
      * Whether one of the keys signed the token, and what the token says, never changes for the
      * same token and keys. So that is remembered, because the signature costs more than everything
      * else together. What does change, such as the time and the keys that are in use, is not part
      * of it and is checked for each request.
      *
      * Remembers only tokens that are valid: anybody can send others, and they would take the
      * places. Requests that bring a new token at the same moment each check it, so none of them
      * has to wait for another.
      */
    private def signedClaims(
        accessToken: AccessToken,
        message: SignedJwt,
        suitableKeys: List[JWK]
    ): IO[AccessTokenError, AccessTokenClaims] =
      ZIO.suspendSucceed {
        val key = (AccessTokenHash.of(accessToken), suitableKeys)
        Option(claimsCache.getIfPresent(key)) match {
          case Some(accessTokenClaims) =>
            CommonCacheCounter.AccessTokens.countHit.as(accessTokenClaims)
          case None =>
            ZIO
              .fromEither(checkSignature(message, suitableKeys))
              .tap(accessTokenClaims =>
                ZIO.succeed(claimsCache.put(key, accessTokenClaims)) *>
                  CommonCacheCounter.AccessTokens.countMiss
              )
        }
      }

    private def checkSignature(
        message: SignedJwt,
        suitableKeys: List[JWK]
    ): Either[AccessTokenError, AccessTokenClaims] =
      if (suitableKeys.exists(message.isSignedBy))
        message.claims[AccessTokenClaims].left.map(AccessTokenError.InvalidClaims(_))
      else Left(AccessTokenError.BadSignature)

    private def parseAccessToken(accessToken: AccessToken): Either[AccessTokenError, SignedJwt] =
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
