package resourceserver.service.introspection

import zio.*

import resourceserver.client.introspection.IntrospectionClient
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.infra.CommonCacheCounter
import resourceserver.model.dpop.AccessTokenHash
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.introspection.IntrospectionResponse
import resourceserver.model.token.AccessToken
import resourceserver.service.UnsupportedClaims
import com.github.benmanes.caffeine.cache.{Cache, Caffeine}

/**
  * Refuses tokens that the authorization server has revoked, and those that it says something about
  * that this API cannot act on. When it cannot be asked, every token that it was not asked about
  * just before is refused.
  */
trait IntrospectionService {
  def check(accessToken: AccessToken): IO[AuthError, Unit]
}

object IntrospectionService {

  private type Answer = Promise[IntrospectionClient.Failure, IntrospectionResponse]

  val layer: URLayer[IntrospectionClient & IntrospectionConfig, IntrospectionService] =
    ZLayer.scoped {
      for {
        introspectionClient <- ZIO.service[IntrospectionClient]
        introspectionConfig <- ZIO.service[IntrospectionConfig]
        service             <- scoped(introspectionClient.introspect, introspectionConfig)
      } yield service
    }

  /**
    * Keeps the answers of the authorization server for a short time, counted from the moment it is
    * asked. A promise is kept, not the answer, so that requests with the same token share one call
    * that has not ended yet. The tokens themselves are not kept, only their hashes.
    */
  private final class LiveIntrospectionService(
      introspect: AccessToken => IO[IntrospectionClient.Failure, IntrospectionResponse],
      answerCache: Cache[AccessTokenHash, Answer],
      scope: Scope
  ) extends IntrospectionService {

    def check(accessToken: AccessToken): IO[AuthError, Unit] =
      ZIO
        .suspendSucceed {
          val accessTokenHash = AccessTokenHash.of(accessToken)
          Option(answerCache.getIfPresent(accessTokenHash)) match {
            case Some(responsePromise) =>
              CommonCacheCounter.Introspection.countHit *> responsePromise.await
            case None => ask(accessToken, accessTokenHash)
          }
        }
        .mapError(_ => AuthError.Unavailable("introspection"))
        .flatMap(introspectionResponse =>
          ZIO.fromEither(checkResponse(introspectionResponse)).mapError(AuthError.InvalidToken(_))
        )

    private def ask(
        accessToken: AccessToken,
        accessTokenHash: AccessTokenHash
    ): IO[IntrospectionClient.Failure, IntrospectionResponse] =
      ZIO.uninterruptibleMask { restore =>
        for {
          newPromise      <- Promise.make[IntrospectionClient.Failure, IntrospectionResponse]
          existingPromise <-
            ZIO.succeed(Option(answerCache.asMap.putIfAbsent(accessTokenHash, newPromise)))
          // In a fiber of its own: others may wait for this answer when the client hangs up
          _ <- complete(newPromise, accessToken, accessTokenHash)
                 .forkIn(scope)
                 .when(existingPromise.isEmpty)
          _ <- if (existingPromise.isEmpty) CommonCacheCounter.Introspection.countMiss
               else CommonCacheCounter.Introspection.countHit
          introspectionResponse <- restore(existingPromise.getOrElse(newPromise).await)
        } yield introspectionResponse
      }

    /**
      * Only the call itself can be interrupted, when the server stops. The promise is always
      * completed, or those that wait for it would wait forever.
      */
    private def complete(
        responsePromise: Answer,
        accessToken: AccessToken,
        accessTokenHash: AccessTokenHash
    ): UIO[Unit] =
      for {
        exit <- introspect(accessToken)
                  .tapErrorCause(cause =>
                    ZIO.logErrorCause("The authorization server was not asked", cause)
                  )
                  .interruptible
                  .exit
        // A failure is not kept: the next request asks again
        _ <- ZIO
               .succeed(answerCache.asMap.remove(accessTokenHash, responsePromise))
               .when(exit.isFailure)
        _ <- responsePromise.done(exit)
      } yield ()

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
  ): URIO[Scope, IntrospectionService] =
    for {
      scope <- ZIO.scope
      clock <- ZIO.clock
    } yield LiveIntrospectionService(
      introspect,
      Caffeine
        .newBuilder()
        .maximumSize(introspectionConfig.cacheSize.toLong)
        // With 0, an answer has expired at once
        .expireAfterWrite(Duration.fromScala(introspectionConfig.cacheTime))
        // The clock of ZIO, so that the tests can set the time
        .ticker(() => Unsafe.unsafely(clock.unsafe.nanoTime()))
        .build[AccessTokenHash, Answer](),
      scope
    )

}
