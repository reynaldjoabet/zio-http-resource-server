package resourceserver.service.introspection

import java.security.MessageDigest
import java.util.HexFormat

import zio.*
import zio.cache.{Cache, Lookup}

import resourceserver.client.introspection.IntrospectionClient
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.introspection.IntrospectionResponse
import resourceserver.model.token.AccessToken
import resourceserver.service.UnsupportedClaims

/**
  * Refuses tokens that the authorization server has revoked, and those that it says something about
  * that this API cannot act on. When it cannot be asked, every token that it was not asked about
  * just before is refused.
  */
trait IntrospectionService {
  def check(accessToken: AccessToken): IO[AuthError, Unit]
}

object IntrospectionService {

  val layer: URLayer[IntrospectionClient & IntrospectionConfig, IntrospectionService] =
    ZLayer.scoped {
      for {
        introspectionClient <- ZIO.service[IntrospectionClient]
        introspectionConfig <- ZIO.service[IntrospectionConfig]
        service             <- scoped(introspectionClient.introspect, introspectionConfig)
      } yield service
    }

  /**
    * Keeps the answers of the authorization server for a short time. Requests with the same token
    * share one call. The tokens themselves are not kept, only their hashes.
    */
  private final class LiveIntrospectionService(
      answerCache: Cache[AccessToken, IntrospectionClient.Failure, IntrospectionResponse],
      scope: Scope
  ) extends IntrospectionService {

    def check(accessToken: AccessToken): IO[AuthError, Unit] =
      answerCache
        .get(accessToken)
        // In a fiber of its own: others may wait for this answer when the client hangs up
        .forkIn(scope)
        .flatMap(_.join)
        .mapError(_ => AuthError.Unavailable("introspection"))
        .flatMap(introspectionResponse =>
          ZIO.fromEither(checkResponse(introspectionResponse)).mapError(AuthError.InvalidToken(_))
        )

    private def checkResponse(
        introspectionResponse: IntrospectionResponse
    ): Either[AccessTokenError, Unit] =
      if (!introspectionResponse.active) Left(AccessTokenError.Revoked)
      else
        UnsupportedClaims.requireAbsent(
          introspectionResponse.authorizationDetails,
          introspectionResponse.act
        )

  }

  def scoped(
      introspect: AccessToken => IO[IntrospectionClient.Failure, IntrospectionResponse],
      introspectionConfig: IntrospectionConfig
  ): URIO[Scope, IntrospectionService] = {
    val lookup = (accessToken: AccessToken) =>
      introspect(accessToken)
        .tapErrorCause(cause => ZIO.logErrorCause("The authorization server was not asked", cause))
    for {
      scope       <- ZIO.scope
      answerCache <- Cache.makeWithKey(introspectionConfig.cacheSize, Lookup(lookup))(
                       {
                         case Exit.Success(_) if introspectionConfig.cacheTime.toNanos > 0 =>
                           Duration.fromScala(introspectionConfig.cacheTime)
                         // In the past: 0 would keep it for the rest of this moment
                         case _ => Duration.fromNanos(-1L)
                       },
                       hash
                     )
    } yield new LiveIntrospectionService(answerCache, scope)
  }

  private def hash(accessToken: AccessToken): String =
    HexFormat.of.formatHex(
      MessageDigest.getInstance("SHA-256").digest(accessToken.value.getBytes("UTF-8"))
    )

}
