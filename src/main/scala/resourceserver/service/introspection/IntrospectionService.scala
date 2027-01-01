package resourceserver.service.introspection

import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

import zio.*
import zio.metrics.Metric

import resourceserver.client.introspection.IntrospectionClient
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.infra.{
  BoundedCache,
  CacheMetrics,
  ConcurrencyLimiter,
  DependencyBreaker,
  LogRateLimiter,
  Tracing
}
import resourceserver.model.dpop.AccessTokenHash
import resourceserver.model.error.{AccessTokenError, AuthError}
import resourceserver.model.error.AuthDependency
import resourceserver.model.introspection.IntrospectionResponse
import resourceserver.model.token.{AccessToken, TokenClaimsPolicy}
import resourceserver.service.TokenClaimsPolicyValidator

/**
  * Refuses tokens that the authorization server has revoked, and those that it says something about
  * that this API cannot act on. When it cannot be asked, every token that it was not asked about
  * just before is refused.
  */
trait IntrospectionService {

  /**
    * @param bypassCache
    *   when true, bypasses any cached answer and asks the authorization server directly
    */
  def introspect(
      accessToken: AccessToken,
      bypassCache: Boolean = false
  ): IO[AuthError, IntrospectionResponse]

}

object IntrospectionService {

  private final case class CachedResponse(startedAtNanos: Long, response: IntrospectionResponse)
  private val activeCalls     = Metric.gauge("introspection_in_flight")
  private val coalesced       = Metric.counter("introspection_coalesced_total")
  private val backoffRefusals = Metric.counter("introspection_backoff_refusals_total")

  private type ResponsePromise = Promise[IntrospectionClient.Failure, IntrospectionResponse]

  // Cap Retry-After so a misconfigured authorization server cannot disable introspection for hours
  private val MaxRetryAfter: Duration = 30.seconds
  private val FailuresLoggedPerSecond = 10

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
    * asked. A separate map keeps pending calls joinable during cache eviction or expiry.
    */
  private final class LiveIntrospectionService(
      fetchResponse: AccessToken => IO[IntrospectionClient.Failure, IntrospectionResponse],
      responseCache: BoundedCache[AccessTokenHash, CachedResponse],
      ttl: Duration,
      retryAfterUntil: Ref[Option[Instant]],
      waitLimiter: ConcurrencyLimiter,
      logLimiter: LogRateLimiter,
      policy: TokenClaimsPolicy,
      breaker: DependencyBreaker,
      scope: Scope
  ) extends IntrospectionService {

    private val inFlightRequests = ConcurrentHashMap[AccessTokenHash, ResponsePromise]()

    private def cached(hash: AccessTokenHash): UIO[Option[IntrospectionResponse]] =
      Clock.nanoTime.map(now =>
        responseCache.get(hash).filter(c => now - c.startedAtNanos < ttl.toNanos).map(_.response)
      )

    // A span of its own, because a request can also wait for a call that another one began
    private def withWaitLimit[A](
        work: IO[IntrospectionClient.Failure, A]
    ): IO[AuthError, A] =
      Tracing.span("introspection_wait")(
        waitLimiter.limit(AuthError.DependencyUnavailable(AuthDependency.Introspection))(
          work.mapError(_ => AuthError.DependencyUnavailable(AuthDependency.Introspection))
        )
      )

    def introspect(
        accessToken: AccessToken,
        bypassCache: Boolean = false
    ): IO[AuthError, IntrospectionResponse] =
      ZIO
        .suspendSucceed {
          val accessTokenHash = accessToken.digest
          if (bypassCache) {
            withWaitLimit(fetchOrJoin(accessToken, accessTokenHash, bypassCache = true))
          } else {
            cached(accessTokenHash).flatMap {
              case Some(response) => CacheMetrics.Introspection.recordHit.as(response)
              case None           =>
                withWaitLimit(fetchOrJoin(accessToken, accessTokenHash, bypassCache = false))
            }
          }
        }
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
            if (now.isBefore(until))
              backoffRefusals.increment *> ZIO.fail(IntrospectionClient.Failure.TooManyRequests())
            else ZIO.unit
          )
      }

    private def fetchOrJoin(
        accessToken: AccessToken,
        accessTokenHash: AccessTokenHash,
        bypassCache: Boolean
    ): IO[IntrospectionClient.Failure, IntrospectionResponse] =
      ZIO.uninterruptibleMask { restore =>
        for {
          newPromise      <- Promise.make[IntrospectionClient.Failure, IntrospectionResponse]
          existingPromise <- if (ttl.isZero) ZIO.none
                             else if (bypassCache) ZIO.succeed {
                               // Supersede earlier calls without interrupting their current waiters.
                               val _ = inFlightRequests.compute(
                                 accessTokenHash,
                                 (_, _) => {
                                   responseCache.invalidate(accessTokenHash)
                                   newPromise
                                 }
                               )
                               Option.empty[ResponsePromise]
                             }
                             else
                               ZIO.succeed(
                                 Option(inFlightRequests.putIfAbsent(accessTokenHash, newPromise))
                               )
          _ <- if (existingPromise.isEmpty)
                 completeRequest(newPromise, accessToken, accessTokenHash, bypassCache)
                   .forkIn(scope)
                   .unit
               else coalesced.increment *> CacheMetrics.Introspection.recordHit
          introspectionResponse <- restore(existingPromise.getOrElse(newPromise).await)
        } yield introspectionResponse
      }

    /**
      * Only the call itself can be interrupted, when the server stops. The promise is always
      * completed, or those that wait for it would wait forever.
      */
    private def completeRequest(
        responsePromise: ResponsePromise,
        accessToken: AccessToken,
        accessTokenHash: AccessTokenHash,
        bypassCache: Boolean
    ): UIO[Unit] =
      ZIO.uninterruptible {
        // A previous flight may have published between the first lookup and registration.
        val prior = if (bypassCache) ZIO.none else cached(accessTokenHash)
        val load  = prior.flatMap {
          case Some(response) => CacheMetrics.Introspection.recordHit.as(response)
          case None           =>
            for {
              _              <- checkRetryAfter
              _              <- CacheMetrics.Introspection.recordMiss
              startedAtNanos <- Clock.nanoTime
              response       <- breaker.protect[IntrospectionClient.Failure, IntrospectionResponse](
                            IntrospectionClient.Failure.TooManyRequests(),
                            _.isOutage
                          )(
                            ZIO.acquireReleaseWith(activeCalls.increment)(_ =>
                              activeCalls.decrement
                            )(_ =>
                              ZIO
                                .suspendSucceed(fetchResponse(accessToken))
                                .interruptible
                                .tapErrorCause(cause =>
                                  logLimiter.limit(
                                    ZIO.logErrorCause(
                                      "The authorization server was not asked",
                                      cause
                                    )
                                  )
                                )
                            )
                          )
              now <- Clock.nanoTime
              _   <- ZIO
                     .succeed {
                       // Serialize publication with fresh checks for this token only.
                       val _ = inFlightRequests.computeIfPresent(
                         accessTokenHash,
                         (_, current) => {
                           if (current eq responsePromise)
                             responseCache
                               .put(accessTokenHash, CachedResponse(startedAtNanos, response))
                           current
                         }
                       )
                     }
                     .when(response.rawClaims.isCacheable && now - startedAtNanos < ttl.toNanos)
            } yield response
        }
        for {
          exit <- load.exit
          _    <- updateRetryAfter(exit)
          _    <- ZIO.succeed(inFlightRequests.remove(accessTokenHash, responsePromise))
          _    <- responsePromise.done(exit)
        } yield ()
      }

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
      if (!introspectionResponse.active) Left(AccessTokenError.Inactive)
      else
        TokenClaimsPolicyValidator.validate(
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
      breaker         <- DependencyBreaker.make("introspection", 3)
      scope           <- ZIO.scope
      retryAfterUntil <- Ref.make(Option.empty[Instant])
      waitLimiter     <- ConcurrencyLimiter.make(introspectionConfig.maxConcurrentWaiters)
      logLimiter      <- LogRateLimiter.make(FailuresLoggedPerSecond)
      ttl              = Duration.fromScala(introspectionConfig.cacheTtl)
      ticker          <- BoundedCache.zioTicker
      responseCache   <- ZIO.succeed(
                         BoundedCache.weighted[AccessTokenHash, CachedResponse](
                           introspectionConfig.cacheMaxUnits.toLong,
                           ttl,
                           ticker
                         )((_, cached) => cached.response.rawClaims.size)
                       )
      _ <- responseCache.observe("introspection")
    } yield LiveIntrospectionService(
      introspect,
      responseCache,
      ttl,
      retryAfterUntil,
      waitLimiter,
      logLimiter,
      policy,
      breaker,
      scope
    )

}
