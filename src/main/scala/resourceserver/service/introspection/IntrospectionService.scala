package resourceserver.service.introspection

import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

import zio.*
import zio.metrics.Metric

import resourceserver.client.introspection.IntrospectionClient
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.infra.{BoundedCache, CommonCacheCounter, CommonLogLimiter, CommonWaitLimiter}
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

  /**
    * @param fresh
    *   when true, bypasses any cached answer and asks the authorization server directly
    */
  def check(
      accessToken: AccessToken,
      fresh: Boolean = false
  ): IO[AuthError, IntrospectionResponse]

}

object IntrospectionService {

  private final case class Cached(started: Long, response: IntrospectionResponse)
  private val activeCalls = Metric.gauge("introspection_in_flight")
  private val coalesced   = Metric.counter("introspection_coalesced_total")
  private val paused      = Metric.counter("introspection_backoff_refusals_total")

  private type Answer = Promise[IntrospectionClient.Failure, IntrospectionResponse]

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
      introspect: AccessToken => IO[IntrospectionClient.Failure, IntrospectionResponse],
      answerCache: BoundedCache[AccessTokenHash, Cached],
      ttl: Duration,
      retryAfterUntil: Ref[Option[Instant]],
      waitLimiter: CommonWaitLimiter,
      logLimiter: CommonLogLimiter,
      policy: TokenClaimsPolicy,
      scope: Scope
  ) extends IntrospectionService {

    private val flights = ConcurrentHashMap[AccessTokenHash, Answer]()

    private def cached(hash: AccessTokenHash): UIO[Option[IntrospectionResponse]] =
      Clock.nanoTime.map(now =>
        answerCache.get(hash).filter(c => now - c.started < ttl.toNanos).map(_.response)
      )

    private def limited[A](
        work: IO[IntrospectionClient.Failure, A]
    ): IO[AuthError, A] =
      waitLimiter.limit(AuthError.Unavailable("introspection"))(
        work.mapError(_ => AuthError.Unavailable("introspection"))
      )

    def check(
        accessToken: AccessToken,
        fresh: Boolean = false
    ): IO[AuthError, IntrospectionResponse] =
      ZIO
        .suspendSucceed {
          val accessTokenHash = accessToken.digest
          if (fresh) {
            limited(ask(accessToken, accessTokenHash, forceFresh = true))
          } else {
            cached(accessTokenHash).flatMap {
              case Some(response) => CommonCacheCounter.Introspection.countHit.as(response)
              case None           => limited(ask(accessToken, accessTokenHash, forceFresh = false))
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
              paused.increment *> ZIO.fail(IntrospectionClient.Failure.TooManyRequests())
            else ZIO.unit
          )
      }

    private def ask(
        accessToken: AccessToken,
        accessTokenHash: AccessTokenHash,
        forceFresh: Boolean
    ): IO[IntrospectionClient.Failure, IntrospectionResponse] =
      ZIO.uninterruptibleMask { restore =>
        for {
          newPromise      <- Promise.make[IntrospectionClient.Failure, IntrospectionResponse]
          existingPromise <- if (ttl.isZero) ZIO.none
                             else if (forceFresh) ZIO.succeed {
                               // Supersede earlier calls without interrupting their current waiters.
                               val _ = flights.compute(
                                 accessTokenHash,
                                 (_, _) => {
                                   answerCache.invalidate(accessTokenHash)
                                   newPromise
                                 }
                               )
                               Option.empty[Answer]
                             }
                             else
                               ZIO.succeed(Option(flights.putIfAbsent(accessTokenHash, newPromise)))
          _ <- if (existingPromise.isEmpty)
                 complete(newPromise, accessToken, accessTokenHash, forceFresh).forkIn(scope).unit
               else coalesced.increment *> CommonCacheCounter.Introspection.countHit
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
        accessTokenHash: AccessTokenHash,
        forceFresh: Boolean
    ): UIO[Unit] =
      ZIO.uninterruptible {
        // A previous flight may have published between the first lookup and registration.
        val prior = if (forceFresh) ZIO.none else cached(accessTokenHash)
        val load  = prior.flatMap {
          case Some(response) => CommonCacheCounter.Introspection.countHit.as(response)
          case None           =>
            for {
              _        <- checkRetryAfter
              _        <- CommonCacheCounter.Introspection.countMiss
              started  <- Clock.nanoTime
              response <- ZIO.acquireReleaseWith(activeCalls.increment)(_ => activeCalls.decrement)(
                            _ =>
                              ZIO
                                .suspendSucceed(introspect(accessToken))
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
              now <- Clock.nanoTime
              _   <- ZIO
                     .succeed {
                       // Serialize publication with fresh checks for this token only.
                       val _ = flights.computeIfPresent(
                         accessTokenHash,
                         (_, current) => {
                           if (current eq responsePromise)
                             answerCache.put(accessTokenHash, Cached(started, response))
                           current
                         }
                       )
                     }
                     .when(response.rawClaims.cacheable && now - started < ttl.toNanos)
            } yield response
        }
        for {
          exit <- load.exit
          _    <- updateRetryAfter(exit)
          _    <- ZIO.succeed(flights.remove(accessTokenHash, responsePromise))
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
      waitLimiter     <- CommonWaitLimiter.make(introspectionConfig.maxWaiting)
      logLimiter      <- CommonLogLimiter.make(FailuresLoggedPerSecond)
      ttl              = Duration.fromScala(introspectionConfig.cacheTime)
      ticker          <- BoundedCache.zioTicker
      answers         <- ZIO.succeed(
                   BoundedCache.weighted[AccessTokenHash, Cached](
                     introspectionConfig.cacheSize.toLong,
                     ttl,
                     ticker
                   )((_, cached) => cached.response.rawClaims.size)
                 )
      _ <- answers.observe("introspection")
    } yield LiveIntrospectionService(
      introspect,
      answers,
      ttl,
      retryAfterUntil,
      waitLimiter,
      logLimiter,
      policy,
      scope
    )

}
