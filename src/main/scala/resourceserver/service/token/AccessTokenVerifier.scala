package resourceserver.service.token

import java.time.Instant

import zio.*

import resourceserver.config.token.AccessTokenConfig
import resourceserver.infra.{BoundedCache, CacheMetrics}
import resourceserver.model.dpop.AccessTokenHash
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.jose.{JwtType, SignedJwt}
import resourceserver.model.token.{AccessToken, AccessTokenClaims}
import resourceserver.repository.keys.SigningKeyRepository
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
    * Cache capacity in 2 KiB units and lifetime of verified claims.
    */
  private val ClaimsCacheMaxUnits      = 10_000L
  private val ClaimsCacheTtl: Duration = 5.minutes

  // Keep only the verified result. The signed token and its serialized text stay out of the cache.
  private final case class CachedVerification(
      keyId: Option[String],
      verificationKey: JWK,
      claims: AccessTokenClaims
  )

  def make(
      accessTokenConfig: AccessTokenConfig,
      signingKeys: SigningKeyRepository
  ): UIO[AccessTokenVerifier] =
    ZIO.succeed(LiveAccessTokenVerifier(accessTokenConfig, signingKeys, newCache()))

  private def newCache() =
    BoundedCache.weighted[AccessTokenHash, CachedVerification](ClaimsCacheMaxUnits, ClaimsCacheTtl)(
      (_, verified) => verified.claims.rawTokenClaims.size
    )

  val layer: URLayer[AccessTokenConfig & SigningKeyRepository, AccessTokenVerifier] =
    ZLayer.scoped {
      for {
        accessTokenConfig <- ZIO.service[AccessTokenConfig]
        signingKeys       <- ZIO.service[SigningKeyRepository]
        cache             <- ZIO.succeed(newCache())
        _                 <- cache.observe("access_tokens")
      } yield LiveAccessTokenVerifier(accessTokenConfig, signingKeys, cache)
    }

  private final class LiveAccessTokenVerifier(
      config: AccessTokenConfig,
      signingKeys: SigningKeyRepository,
      claimsCache: BoundedCache[AccessTokenHash, CachedVerification]
  ) extends AccessTokenVerifier {

    def verify(accessToken: AccessToken): IO[AuthError, AccessTokenClaims] =
      for {
        claims <- resolveVerifiedClaims(accessToken)
        now    <- Clock.instant
        _      <- ZIO.fromEither(checkClaims(claims, now)).mapError(AuthError.InvalidToken(_))
      } yield claims

    // A hit still needs a current key lookup. Only the exact key that verified the token
    // can authorize reuse. A refreshed key set may require a new signature check.
    private def resolveVerifiedClaims(token: AccessToken): IO[AuthError, AccessTokenClaims] =
      ZIO.suspendSucceed {
        claimsCache.get(token.digest) match {
          case Some(verified) =>
            signingKeys.find(verified.keyId).flatMap { keys =>
              if (keys.exists(_ eq verified.verificationKey))
                CacheMetrics.AccessTokens.recordHit.as(verified.claims)
              else
                parse(token).flatMap(jwt => verifySignatureAndCache(token.digest, jwt, keys))
            }
          case None =>
            parse(token).flatMap(jwt =>
              signingKeys
                .find(jwt.keyId)
                .flatMap(keys => verifySignatureAndCache(token.digest, jwt, keys))
            )
        }
      }

    private def parse(token: AccessToken): IO[AuthError, SignedJwt] =
      ZIO.fromEither(parseAccessToken(token)).mapError(AuthError.InvalidToken(_))

    private def verifySignatureAndCache(
        digest: AccessTokenHash,
        jwt: SignedJwt,
        candidates: List[JWK]
    ): IO[AuthError, AccessTokenClaims] = {
      val compatibleKeys = candidates.filter(jwt.canBeVerifiedBy)
      val result         = for {
        _               <- checkCondition(compatibleKeys.nonEmpty, AccessTokenError.UnknownKey)
        verificationKey <-
          compatibleKeys.find(jwt.isVerifiedBy).toRight(AccessTokenError.BadSignature)
        (claims, raw) <-
          jwt.claimsWithRaw[AccessTokenClaims].left.map(AccessTokenError.InvalidClaims(_))
      } yield CachedVerification(jwt.keyId, verificationKey, claims.withRawTokenClaims(raw))

      ZIO.fromEither(result).mapError(AuthError.InvalidToken(_)).flatMap { verified =>
        ZIO
          .succeed(claimsCache.put(digest, verified))
          .when(verified.claims.rawTokenClaims.isCacheable) *>
          CacheMetrics.AccessTokens.recordMiss.as(verified.claims)
      }
    }

    private def parseAccessToken(accessToken: AccessToken): Either[AccessTokenError, SignedJwt] =
      for {
        signedToken <- SignedJwt.read(accessToken.value).toRight(AccessTokenError.Malformed)
        _           <- checkCondition(signedToken.hasType(JwtType.AccessToken), AccessTokenError.WrongType)
        _           <- checkCondition(
               signedToken.allowedAlgorithm.exists(config.algorithms.contains),
               AccessTokenError.AlgorithmNotAllowed
             )
      } yield signedToken

    private def checkClaims(
        accessTokenClaims: AccessTokenClaims,
        now: Instant
    ): Either[AccessTokenError, Unit] = {
      val earliestValidTime = now.minusNanos(config.clockSkew.toNanos)
      val latestValidTime   = now.plusNanos(config.clockSkew.toNanos)
      for {
        _ <- checkCondition(accessTokenClaims.iss == config.issuer, AccessTokenError.WrongIssuer)
        _ <-
          checkCondition(
            accessTokenClaims.aud.contains(config.audience),
            AccessTokenError.WrongAudience
          )
        _ <- checkCondition(
               earliestValidTime.isBefore(accessTokenClaims.exp),
               AccessTokenError.Expired
             )
        _ <- checkCondition(
               (accessTokenClaims.iat :: accessTokenClaims.nbf.toList ++ accessTokenClaims.authTime.toList)
                 .forall(!_.isAfter(latestValidTime)),
               AccessTokenError.NotYetValid
             )
      } yield ()
    }

    private def checkCondition(
        condition: Boolean,
        error: => AccessTokenError
    ): Either[AccessTokenError, Unit] =
      Either.cond(condition, (), error)

  }

}
