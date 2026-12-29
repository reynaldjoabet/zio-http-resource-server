package resourceserver.service.token

import java.security.MessageDigest
import java.time.Instant
import java.util.HexFormat

import zio.*
import zio.cache.{Cache, Lookup}

import resourceserver.config.token.AccessTokenConfig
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
  private val RememberedTokens       = 10_000
  private val RememberTime: Duration = 5.minutes

  def make(
      accessTokenConfig: AccessTokenConfig,
      signingKeys: SigningKeyRepository
  ): UIO[AccessTokenVerifier] =
    Cache
      .makeWithKey(RememberedTokens, Lookup((signedToken: SignedToken) => signedToken.readClaims))(
        {
          case Exit.Success(_) => RememberTime
          // In the past. The verifier removes it as well
          case Exit.Failure(_) => Duration.fromNanos(-1L)
        },
        _.key
      )
      .map(LiveAccessTokenVerifier(accessTokenConfig, signingKeys, _))

  val layer: URLayer[AccessTokenConfig & SigningKeyRepository, AccessTokenVerifier] =
    ZLayer {
      for {
        accessTokenConfig   <- ZIO.service[AccessTokenConfig]
        signingKeys         <- ZIO.service[SigningKeyRepository]
        accessTokenVerifier <- make(accessTokenConfig, signingKeys)
      } yield accessTokenVerifier
    }

  /**
    * A token and the keys that may have signed it. Whether one of them did, and what the token
    * says, never changes for the same token and keys. So that is remembered, because the signature
    * costs more than everything else together. What does change, such as the time and the keys that
    * are in use, is not part of it and is checked for each request.
    */
  private final class SignedToken(
      accessToken: AccessToken,
      message: SignedJwt,
      suitableKeys: List[JWK]
  ) {

    /**
      * The hash, so that the tokens themselves are not kept.
      */
    def key: (String, List[JWK]) = (
      HexFormat.of.formatHex(
        MessageDigest.getInstance("SHA-256").digest(accessToken.value.getBytes("UTF-8"))
      ),
      suitableKeys
    )

    def readClaims: IO[AccessTokenError, AccessTokenClaims] =
      ZIO.suspendSucceed(
        if (suitableKeys.exists(message.isSignedBy))
          ZIO
            .fromEither(message.claims[AccessTokenClaims])
            .mapError(AccessTokenError.InvalidClaims(_))
        else ZIO.fail(AccessTokenError.BadSignature)
      )

  }

  private final class LiveAccessTokenVerifier(
      config: AccessTokenConfig,
      signingKeys: SigningKeyRepository,
      claimsCache: Cache[SignedToken, AccessTokenError, AccessTokenClaims]
  ) extends AccessTokenVerifier {

    def verify(accessToken: AccessToken): IO[AuthError, AccessTokenClaims] =
      for {
        message     <- ZIO.fromEither(read(accessToken)).mapError(AuthError.InvalidToken(_))
        found       <- signingKeys.find(message.keyId)
        now         <- Clock.instant
        suitableKeys = found.filter(message.canBeSignedBy)
        _           <- ZIO
               .fail(AuthError.InvalidToken(AccessTokenError.UnknownKey))
               .when(suitableKeys.isEmpty)
        signedToken        = SignedToken(accessToken, message, suitableKeys)
        accessTokenClaims <-
          claimsCache
            .get(signedToken)
            // A cache keeps the place of a failure too, and anybody can send tokens that are not valid
            .tapError(_ => claimsCache.invalidate(signedToken))
            // Otherwise a client that hangs up could stop the check for others that wait for it. It takes no time
            .uninterruptible
            .mapError(AuthError.InvalidToken(_))
        _ <- ZIO.fromEither(checkClaims(accessTokenClaims, now)).mapError(AuthError.InvalidToken(_))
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
