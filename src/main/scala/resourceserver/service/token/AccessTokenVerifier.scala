package resourceserver.service.token

import java.time.Instant

import zio.*

import resourceserver.config.token.AccessTokenConfig
import resourceserver.infra.{BoundedCache, CommonCacheCounter}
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
    * How many tokens it remembers, and for how long. A client uses its token for many requests.
    */
  private val RememberedTokens       = 10_000L
  private val RememberTime: Duration = 5.minutes

  // Keep only the verified result. The signed token and its serialized text stay out of the cache.
  private final case class Verified(keyId: Option[String], signer: JWK, claims: AccessTokenClaims)

  def make(
      accessTokenConfig: AccessTokenConfig,
      signingKeys: SigningKeyRepository
  ): UIO[AccessTokenVerifier] =
    ZIO.succeed(LiveAccessTokenVerifier(accessTokenConfig, signingKeys, newCache()))

  private def newCache() =
    BoundedCache.weighted[AccessTokenHash, Verified](RememberedTokens, RememberTime)(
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
      claimsCache: BoundedCache[AccessTokenHash, Verified]
  ) extends AccessTokenVerifier {

    def verify(accessToken: AccessToken): IO[AuthError, AccessTokenClaims] =
      for {
        claims <- signedClaims(accessToken)
        now    <- Clock.instant
        _      <- ZIO.fromEither(checkClaims(claims, now)).mapError(AuthError.InvalidToken(_))
      } yield claims

    // A hit still needs a current key lookup. Only the exact key that verified the token
    // can authorize reuse. A refreshed key set may require a new signature check.
    private def signedClaims(token: AccessToken): IO[AuthError, AccessTokenClaims] =
      ZIO.suspendSucceed {
        claimsCache.get(token.digest) match {
          case Some(verified) =>
            signingKeys.find(verified.keyId).flatMap { keys =>
              if (keys.exists(_ eq verified.signer))
                CommonCacheCounter.AccessTokens.countHit.as(verified.claims)
              else
                parse(token).flatMap(jwt => checkSignature(token.digest, jwt, keys))
            }
          case None =>
            parse(token).flatMap(jwt =>
              signingKeys.find(jwt.keyId).flatMap(keys => checkSignature(token.digest, jwt, keys))
            )
        }
      }

    private def parse(token: AccessToken): IO[AuthError, SignedJwt] =
      ZIO.fromEither(parseAccessToken(token)).mapError(AuthError.InvalidToken(_))

    private def checkSignature(
        digest: AccessTokenHash,
        jwt: SignedJwt,
        candidates: List[JWK]
    ): IO[AuthError, AccessTokenClaims] = {
      val suitable = candidates.filter(jwt.canBeSignedBy)
      val result   = for {
        _             <- checkCondition(suitable.nonEmpty, AccessTokenError.UnknownKey)
        signer        <- suitable.find(jwt.isSignedBy).toRight(AccessTokenError.BadSignature)
        (claims, raw) <-
          jwt.claimsWithRaw[AccessTokenClaims].left.map(AccessTokenError.InvalidClaims(_))
      } yield Verified(jwt.keyId, signer, claims.withRawTokenClaims(raw))

      ZIO.fromEither(result).mapError(AuthError.InvalidToken(_)).flatMap { verified =>
        ZIO
          .succeed(claimsCache.put(digest, verified))
          .when(verified.claims.rawTokenClaims.cacheable) *>
          CommonCacheCounter.AccessTokens.countMiss.as(verified.claims)
      }
    }

    private def parseAccessToken(accessToken: AccessToken): Either[AccessTokenError, SignedJwt] =
      for {
        signedToken <- SignedJwt.read(accessToken.value).toRight(AccessTokenError.Malformed)
        _           <- checkCondition(signedToken.hasType(JwtType.AccessToken), AccessTokenError.WrongType)
        _           <- checkCondition(signedToken.algorithm.isDefined, AccessTokenError.AlgorithmNotAllowed)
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
