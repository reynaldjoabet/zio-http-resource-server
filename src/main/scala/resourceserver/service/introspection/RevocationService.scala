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

/**
  * Refuses tokens that the authorization server has revoked. When it cannot be asked, every token
  * that it was not asked about just before is refused.
  */
trait RevocationService {
  def check(token: AccessToken): IO[AuthError, Unit]
}

object RevocationService {

  val layer: URLayer[IntrospectionClient & IntrospectionConfig, RevocationService] =
    ZLayer.scoped {
      for {
        client  <- ZIO.service[IntrospectionClient]
        config  <- ZIO.service[IntrospectionConfig]
        service <- scoped(client.ask, config)
      } yield service
    }

  /**
    * Keeps the answers of the authorization server for a short time. Requests with the same token
    * share one call. The tokens themselves are not kept, only their hashes.
    */
  private final class LiveRevocationService(
      answerCache: Cache[AccessToken, IntrospectionClient.Failure, Boolean],
      scope: Scope
  ) extends RevocationService {

    def check(token: AccessToken): IO[AuthError, Unit] =
      answerCache
        .get(token)
        // In a fiber of its own: others may wait for this answer when the client hangs up
        .forkIn(scope)
        .flatMap(_.join)
        .mapError(_ => AuthError.Unavailable("introspection"))
        .filterOrFail(identity)(AuthError.InvalidToken(AccessTokenError.Revoked))
        .unit

  }

  def scoped(
      ask: AccessToken => IO[IntrospectionClient.Failure, IntrospectionResponse],
      config: IntrospectionConfig
  ): URIO[Scope, RevocationService] = {
    val lookup = (token: AccessToken) =>
      ask(token)
        .map(_.active)
        .tapErrorCause(cause => ZIO.logErrorCause("The authorization server was not asked", cause))
    for {
      scope       <- ZIO.scope
      answerCache <- Cache.makeWithKey(config.cacheSize, Lookup(lookup))(
                       {
                         case Exit.Success(_) if config.cacheTime.toNanos > 0 =>
                           Duration.fromScala(config.cacheTime)
                         // In the past: 0 would keep it for the rest of this moment
                         case _ => Duration.fromNanos(-1L)
                       },
                       hash
                     )
    } yield new LiveRevocationService(answerCache, scope)
  }

  private def hash(token: AccessToken): String =
    HexFormat.of.formatHex(
      MessageDigest.getInstance("SHA-256").digest(token.value.getBytes("UTF-8"))
    )

}
