package resourceserver.service.introspection

import java.time.Instant

import zio.*

import resourceserver.client.introspection.IntrospectionClient
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.infra.{BoundedCache, CommonCacheCounter}
import resourceserver.model.dpop.AccessTokenHash
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.introspection.IntrospectionResponse
import resourceserver.model.token.{AccessToken, TokenClaimsPolicy}
import resourceserver.service.UnsupportedClaims

/**
  * Refuses tokens that the authorization server has revoked, and those that it says something about
  * that this API cannot act on. When it cannot be asked, every token that it was not asked about
  * just before is refused.
  */
trait IntrospectionService {
  def check(accessToken: AccessToken): IO[AuthError, IntrospectionResponse]
}

object IntrospectionService {

  private type Answer = Promise[IntrospectionClient.Failure, IntrospectionResponse]

  // Cap Retry-After so a misconfigured authorization server cannot disable introspection for hours
  private val MaxRetryAfter: Duration = 30.seconds

  val layer: URLayer[
    IntrospectionClient & IntrospectionConfig & TokenClaimsPolicy,
    IntrospectionService
  ] =
    ZLayer.scoped {
      for {
        introspectionClient <- ZIO.service[IntrospectionClient]
        introspectionConfig <- ZIO.service[IntrospectionConfig]
        policy              <- ZIO.service[TokenClaimsPolicy]
        service             <- scoped(introspectionClient.introspect, introspectionConfig, policy)
      } yield service
    }

  /**
    * Keeps the answers of the authorization server for a short time, counted from the moment it is
    * asked. A promise is kept, not the answer, so that requests with the same token share one call
    * that has not ended yet. The tokens themselves are not kept, only their hashes.
    */
  private final class LiveIntrospectionService(
      introspect: AccessToken => IO[IntrospectionClient.Failure, IntrospectionResponse],
      answerCache: BoundedCache[AccessTokenHash, Answer],
      retryAfterUntil: Ref[Option[Instant]],
      policy: TokenClaimsPolicy,
      scope: Scope
  ) extends IntrospectionService {

    def check(accessToken: AccessToken): IO[AuthError, IntrospectionResponse] =
      ZIO
        .suspendSucceed {
          val accessTokenHash = accessToken.digest
          answerCache.get(accessTokenHash) match {
            case Some(responsePromise) =>
              CommonCacheCounter.Introspection.countHit *> responsePromise.await
            case None =>
              checkRetryAfter *> ask(accessToken, accessTokenHash)
          }
        }
        .mapError(_ => AuthError.Unavailable("introspection"))
        .flatMap(introspectionResponse =>
          ZIO
            .fromEither(checkResponse(introspectionResponse))
            .mapError(AuthError.InvalidToken(_))
            .as(introspectionResponse)
        )

    private val checkRetryAfter: IO[IntrospectionClient.Failure, Unit] =
      retryAfterUntil.get.flatMap {
        case None        => ZIO.unit
        case Some(until) =>
          Clock.instant.flatMap(now =>
            if (now.isBefore(until)) ZIO.fail(IntrospectionClient.Failure.TooManyRequests())
            else ZIO.unit
          )
      }

    private def ask(
        accessToken: AccessToken,
        accessTokenHash: AccessTokenHash
    ): IO[IntrospectionClient.Failure, IntrospectionResponse] =
      ZIO.uninterruptibleMask { restore =>
        for {
          newPromise      <- Promise.make[IntrospectionClient.Failure, IntrospectionResponse]
          existingPromise <-
            ZIO.succeed(answerCache.putIfAbsent(accessTokenHash, newPromise))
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
        _ <- updateRetryAfter(exit)
        // Share large responses with current waiters only.
        _ <- ZIO
               .succeed(answerCache.removeIfEqual(accessTokenHash, responsePromise))
               .when(exit match {
                 case Exit.Success(response) => !response.rawClaims.cacheable
                 case Exit.Failure(_)        => true
               })
        _ <- responsePromise.done(exit)
      } yield ()

    private def updateRetryAfter(
        exit: Exit[IntrospectionClient.Failure, IntrospectionResponse]
    ): UIO[Unit] =
      exit match {
        case Exit.Success(_)     => ZIO.unit // Another request may have installed a newer deadline.
        case Exit.Failure(cause) =>
          cause.failureOption match {
            case Some(IntrospectionClient.Failure.TooManyRequests(Some(delay))) if !delay.isZero =>
              val capped = if (delay > MaxRetryAfter) MaxRetryAfter else delay
              Clock.instant.flatMap { now =>
                val until = now.plusNanos(capped.toNanos)
                retryAfterUntil.update {
                  case Some(existing) if existing.isAfter(until) => Some(existing)
                  case _                                         => Some(until)
                }
              }
            case _ => ZIO.unit
          }
      }

    private def checkResponse(
        introspectionResponse: IntrospectionResponse
    ): Either[AccessTokenError, Unit] =
      if (!introspectionResponse.active) Left(AccessTokenError.Revoked)
      else
        UnsupportedClaims.requireAbsent(
          introspectionResponse.authorizationDetails,
          introspectionResponse.act,
          policy
        )

  }

  def scoped(
      introspect: AccessToken => IO[IntrospectionClient.Failure, IntrospectionResponse],
      introspectionConfig: IntrospectionConfig,
      policy: TokenClaimsPolicy = TokenClaimsPolicy.Strict
  ): URIO[Scope, IntrospectionService] =
    for {
      scope           <- ZIO.scope
      retryAfterUntil <- Ref.make(Option.empty[Instant])
      answers         <- BoundedCache.makeWithZioClock[AccessTokenHash, Answer](
                   introspectionConfig.cacheSize.toLong,
                   Duration.fromScala(introspectionConfig.cacheTime)
                 )
    } yield LiveIntrospectionService(introspect, answers, retryAfterUntil, policy, scope)

}
