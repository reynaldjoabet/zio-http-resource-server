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
    lastReloadAttempt: Ref.Synchronized[Option[RemoteSigningKeyRepository.ReloadAttempt]],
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
    lastReloadAttempt
      .modifyZIO { previous =>
        // Another request or a scheduled refresh may have loaded the key while we waited.
        findLoaded(keyId).flatMap {
          case Nil =>
            Clock.instant.flatMap { now =>
              previous match {
                case Some(attempt)
                    if now.isBefore(attempt.at.plusNanos(config.reloadPause.toNanos)) =>
                  ZIO.succeed((attempt.succeeded, previous))
                case _ =>
                  refresh.map(ok => (ok, Some(ReloadAttempt(now, ok))))
              }
            }
          case _ => ZIO.succeed((true, previous))
        }
      }
      .flatMap { succeeded =>
        // The key may be new, so it must not be called unknown when we could not look.
        if (succeeded) findLoaded(keyId) else ZIO.fail(Unavailable)
      }

  // Serialize both kinds of refresh so that an older response cannot replace newer keys.
  // A successful scheduled load resolves a previous failure without extending the reload pause.
  private def refreshScheduled: UIO[Unit] =
    lastReloadAttempt.updateZIO { previous =>
      refresh.map(ok => if (ok) previous.map(_.copy(succeeded = true)) else previous)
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
      lastReloadAttempt         <- Ref.Synchronized.make(Option.empty[ReloadAttempt])
      remoteSigningKeyRepository =
        RemoteSigningKeyRepository(
          load,
          signingKeyConfig,
          loadedKeys,
          lastReloadAttempt,
          scope
        )
      _ <- remoteSigningKeyRepository.refreshScheduled
             .schedule(Schedule.spaced(Duration.fromScala(signingKeyConfig.refreshEvery)).jittered)
             .forkScoped
      _ <- ZIO.logInfo("Signing keys loaded") @@ LogContext.details("count" -> keys.size)
    } yield remoteSigningKeyRepository

}
