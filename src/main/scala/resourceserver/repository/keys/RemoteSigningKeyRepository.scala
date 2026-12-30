package resourceserver.repository.keys

import java.time.Instant

import zio.*
import zio.metrics.Metric

import resourceserver.client.keys.SigningKeyClient
import resourceserver.config.keys.SigningKeyConfig
import resourceserver.infra.{CommonRetry, LogContext}
import resourceserver.model.error.AuthError
import com.nimbusds.jose.jwk.JWK

/**
  * Keeps the keys of the authorization server in memory and loads them again regularly, and once
  * more for a `kid` that it does not know, because the server may just have changed its key.
  */
final class RemoteSigningKeyRepository private (
    load: IO[SigningKeyClient.Failure, List[JWK]],
    config: SigningKeyConfig,
    loadedKeys: Ref[RemoteSigningKeyRepository.LoadedKeys],
    lastReloadAttempt: Ref[RemoteSigningKeyRepository.ReloadAttempt],
    reloadLock: Semaphore,
    scope: Scope
) extends SigningKeyRepository {

  import RemoteSigningKeyRepository.*

  def find(keyId: Option[String]): IO[AuthError.Unavailable, List[JWK]] =
    findLoaded(keyId).flatMap {
      case Nil =>
        // In a fiber of its own, so that a client that hangs up does not stop it for the others
        findAfterReload(keyId).forkIn(scope).flatMap(_.join)
      case matchingKeys => ZIO.succeed(matchingKeys)
    }

  private def findLoaded(keyId: Option[String]): IO[AuthError.Unavailable, List[JWK]] =
    for {
      now         <- Clock.instant
      keySnapshot <- loadedKeys.get
      _           <- ZIO.fail(Unavailable).when(now.isAfter(keySnapshot.at.plusNanos(config.maxAge.toNanos)))
    } yield keySnapshot.keys.filter(key => keyId.forall(id => Option(key.getKeyID).contains(id)))

  private def findAfterReload(keyId: Option[String]): IO[AuthError.Unavailable, List[JWK]] =
    reloadLock.withPermit {
      // Another request may have loaded them while this one waited
      findLoaded(keyId).flatMap {
        case Nil =>
          for {
            now                   <- Clock.instant
            previousReloadAttempt <- lastReloadAttempt.get
            isDue                  = !now.isBefore(previousReloadAttempt.at.plusNanos(config.reloadPause.toNanos))
            // Written before the call, so that a call that dies counts as well
            _ <- lastReloadAttempt.set(ReloadAttempt(now, succeeded = false)).when(isDue)
            _ <-
              refresh
                .tap(reloadSucceeded => lastReloadAttempt.set(ReloadAttempt(now, reloadSucceeded)))
                .when(isDue)
            succeeded <- lastReloadAttempt.get.map(_.succeeded)
            // The key may be new, so it must not be called unknown when we could not look
            _            <- ZIO.fail(Unavailable).unless(succeeded)
            matchingKeys <- findLoaded(keyId)
          } yield matchingKeys
        case matchingKeys => ZIO.succeed(matchingKeys)
      }
    }

  /**
    * Loads the keys. When that fails, the old ones stay, and the answer is false.
    */
  private val refresh: UIO[Boolean] =
    load
      .flatMap(keys =>
        Clock.instant.flatMap(now => loadedKeys.set(LoadedKeys(keys, now)) *> recordLoad(now))
      )
      .as(true)
      .catchAllCause(cause =>
        ZIO.logErrorCause("Signing keys not refreshed, the old ones stay in use", cause).as(false)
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

  private def recordLoad(at: Instant): UIO[Unit] = lastLoad.set(at.getEpochSecond.toDouble)

  private val Unavailable: AuthError.Unavailable = new AuthError.Unavailable("signing keys")

  private final case class LoadedKeys(keys: List[JWK], at: Instant)

  private final case class ReloadAttempt(at: Instant, succeeded: Boolean)

  /**
    * Fails when the keys cannot be loaded, so that no server starts without them.
    */
  def scoped(
      load: IO[SigningKeyClient.Failure, List[JWK]],
      signingKeyConfig: SigningKeyConfig
  ): ZIO[Scope, SigningKeyClient.Failure, SigningKeyRepository] =
    for {
      scope                     <- ZIO.scope
      keys                      <- load.retry(CommonRetry.untilUp.whileInput(_.isTemporary))
      now                       <- Clock.instant
      _                         <- recordLoad(now)
      loadedKeys                <- Ref.make(LoadedKeys(keys, now))
      lastReloadAttempt         <- Ref.make(ReloadAttempt(Instant.EPOCH, succeeded = true))
      reloadLock                <- Semaphore.make(1)
      remoteSigningKeyRepository =
        RemoteSigningKeyRepository(
          load,
          signingKeyConfig,
          loadedKeys,
          lastReloadAttempt,
          reloadLock,
          scope
        )
      _ <- remoteSigningKeyRepository.refresh
             .schedule(Schedule.spaced(Duration.fromScala(signingKeyConfig.refreshEvery)).jittered)
             .forkScoped
      _ <- ZIO.logInfo("Signing keys loaded") @@ LogContext.details("count" -> keys.size)
    } yield remoteSigningKeyRepository

}
