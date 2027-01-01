package resourceserver.repository.keys

import java.time.Instant

import zio.*
import zio.metrics.Metric

import resourceserver.client.keys.SigningKeyClient
import resourceserver.config.keys.SigningKeyConfig
import resourceserver.infra.{ConcurrencyLimiter, LogContext, RetrySchedules}
import resourceserver.model.error.AuthDependency
import resourceserver.model.error.AuthError
import com.nimbusds.jose.jwk.JWK

/**
  * Keeps the keys of the authorization server in memory and loads them again regularly, and once
  * more for a `kid` that it does not know or when the snapshot has expired, because the server may
  * have rotated keys or recovered from an outage.
  */
final class RemoteSigningKeyRepository private (
    load: IO[SigningKeyClient.Failure, List[JWK]],
    config: SigningKeyConfig,
    loadedKeys: Ref[RemoteSigningKeyRepository.JwksSnapshot],
    reloadState: Ref[RemoteSigningKeyRepository.ReloadState],
    waitLimiter: ConcurrencyLimiter,
    scope: Scope
) extends SigningKeyRepository {

  import RemoteSigningKeyRepository.*

  def find(keyId: Option[String]): IO[AuthError.DependencyUnavailable, List[JWK]] =
    findLoaded(keyId).flatMap {
      case Some(matchingKeys) if matchingKeys.nonEmpty => ZIO.succeed(matchingKeys)
      case _                                           => waitLimiter.limit(Unavailable)(reloadAndFind(keyId))
    }

  private def findLoaded(keyId: Option[String]): UIO[Option[List[JWK]]] =
    for {
      now         <- Clock.instant
      keySnapshot <- loadedKeys.get
    } yield
      if (now.isAfter(keySnapshot.loadedAt.plusNanos(config.maxAge.toNanos))) None
      else
        Some(keySnapshot.matching(keyId))

  private def reloadAndFind(keyId: Option[String]): IO[AuthError.DependencyUnavailable, List[JWK]] =
    ZIO.uninterruptibleMask { restore =>
      for {
        now        <- Clock.instant
        newPromise <- Promise.make[Nothing, Boolean]
        action     <- reloadState.modify { state =>
                    state.inFlight match {
                      case Some(existing) => (ReloadAction.Wait(existing), state)
                      case None           =>
                        state.lastAttempt match {
                          case Some(attempt)
                              if now.isBefore(
                                attempt.attemptedAt.plusNanos(config.reloadCooldown.toNanos)
                              ) =>
                            (ReloadAction.Cooldown(attempt.succeeded), state)
                          case _ =>
                            (
                              ReloadAction.Run(newPromise),
                              state.copy(inFlight = Some(newPromise))
                            )
                        }
                    }
                  }
        succeeded <- action match {
                       case ReloadAction.Wait(existing) => restore(existing.await)
                       case ReloadAction.Cooldown(ok)   => ZIO.succeed(ok)
                       case ReloadAction.Run(promise)   =>
                         // One fiber in the repository's scope, so a client that hangs up does
                         // not cancel the load for other waiting requests.
                         runReload(promise, scheduled = false, startedAt = now, refresh)
                           .forkIn(scope) *>
                           restore(promise.await)
                     }
        result <-
          if (succeeded)
            findLoaded(keyId).someOrFail(Unavailable)
          else ZIO.fail(Unavailable)
      } yield result
    }

  // Serialize both kinds of refresh so that an older response cannot replace newer keys.
  // A successful scheduled load resolves a previous failure without extending the reload pause.
  private def refreshScheduled: UIO[Unit] =
    ZIO.uninterruptibleMask { restore =>
      for {
        now        <- Clock.instant
        newPromise <- Promise.make[Nothing, Boolean]
        action     <- reloadState.modify { state =>
                    state.inFlight match {
                      case Some(existing) => (ReloadAction.Wait(existing), state)
                      case None           =>
                        (
                          ReloadAction.Run(newPromise),
                          state.copy(inFlight = Some(newPromise))
                        )
                    }
                  }
        _ <- action match {
               case ReloadAction.Wait(existing) => restore(existing.await).unit
               case ReloadAction.Cooldown(_)    => ZIO.unit
               case ReloadAction.Run(promise)   =>
                 runReload(promise, scheduled = true, startedAt = now, restore(refresh))
             }
      } yield ()
    }

  private def runReload(
      promise: Promise[Nothing, Boolean],
      scheduled: Boolean,
      startedAt: Instant,
      execute: UIO[Boolean]
  ): UIO[Unit] =
    execute.exit.flatMap { exit =>
      val ok = exit.getOrElse(_ => false)
      reloadState.update { state =>
        val nextAttempt =
          if (scheduled)
            if (ok) state.lastAttempt.map(_.copy(succeeded = true)) else state.lastAttempt
          else Some(ReloadAttempt(startedAt, ok))
        ReloadState(inFlight = None, lastAttempt = nextAttempt)
      } *> promise.succeed(ok).unit
    }

  /**
    * Loads the keys. When that fails, the old ones stay, and the answer is false. Unchanged keys
    * keep their previous JWK instance so token verification cache hits survive periodic refreshes.
    */
  private val refresh: UIO[Boolean] =
    load
      .flatMap(keys =>
        Clock.instant.flatMap(now =>
          loadedKeys.update { current =>
            val preserved = keys.map(fresh => current.keys.find(_.equals(fresh)).getOrElse(fresh))
            JwksSnapshot(preserved, now)
          } *> recordLoad(now)
        )
      )
      .as(true)
      .catchAllCause(cause =>
        if (cause.isInterruptedOnly) ZIO.refailCause(cause.stripFailures)
        else
          ZIO
            .logErrorCause("Signing keys not refreshed, the old ones stay in use", cause)
            .as(false)
      )

}

object RemoteSigningKeyRepository {

  val layer: ZLayer[
    SigningKeyClient & SigningKeyConfig,
    SigningKeyClient.Failure,
    SigningKeyRepository
  ] =
    ZLayer.scoped {
      for {
        signingKeyClient     <- ZIO.service[SigningKeyClient]
        signingKeyConfig     <- ZIO.service[SigningKeyConfig]
        signingKeyRepository <- scoped(signingKeyClient.load, signingKeyConfig)
      } yield signingKeyRepository
    }

  private val lastLoad = Metric.gauge(
    "signing_keys_loaded_timestamp_seconds",
    "When the keys of the authorization server were last loaded, in seconds since 1970"
  )

  private def recordLoad(loadedAt: Instant): UIO[Unit] =
    lastLoad.set(loadedAt.getEpochSecond.toDouble)

  private val Unavailable: AuthError.DependencyUnavailable =
    new AuthError.DependencyUnavailable(AuthDependency.SigningKeys)

  private final case class JwksSnapshot(keys: List[JWK], loadedAt: Instant) {

    // Index each immutable snapshot once. Several signing keys may share the same identifier.
    private val byId = keys.groupBy(key => Option(key.getKeyID))

    def matching(id: Option[String]): List[JWK] =
      if (id.isEmpty) keys else byId.getOrElse(id, Nil)

  }

  private final case class ReloadAttempt(attemptedAt: Instant, succeeded: Boolean)

  private final case class ReloadState(
      inFlight: Option[Promise[Nothing, Boolean]],
      lastAttempt: Option[ReloadAttempt]
  )

  private enum ReloadAction {

    case Wait(promise: Promise[Nothing, Boolean])
    case Cooldown(succeeded: Boolean)
    case Run(promise: Promise[Nothing, Boolean])

  }

  /**
    * Fails when the keys cannot be loaded, so that no server starts without them.
    */
  def scoped(
      load: IO[SigningKeyClient.Failure, List[JWK]],
      signingKeyConfig: SigningKeyConfig
  ): ZIO[Scope, SigningKeyClient.Failure, SigningKeyRepository] =
    for {
      scope                     <- ZIO.scope
      keys                      <- load.retry(RetrySchedules.startupBackoff.whileInput(_.isRetryable))
      now                       <- Clock.instant
      _                         <- recordLoad(now)
      loadedKeys                <- Ref.make(JwksSnapshot(keys, now))
      reloadState               <- Ref.make(ReloadState(None, None))
      waitLimiter               <- ConcurrencyLimiter.make(signingKeyConfig.maxConcurrentWaiters)
      remoteSigningKeyRepository =
        RemoteSigningKeyRepository(
          load,
          signingKeyConfig,
          loadedKeys,
          reloadState,
          waitLimiter,
          scope
        )
      _ <-
        remoteSigningKeyRepository.refreshScheduled
          .schedule(Schedule.spaced(Duration.fromScala(signingKeyConfig.refreshInterval)).jittered)
          .forkScoped
      _ <- ZIO.logInfo("Signing keys loaded") @@ LogContext.details("count" -> keys.size)
    } yield remoteSigningKeyRepository

}
