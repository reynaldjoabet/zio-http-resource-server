package resourceserver.config.keys

import java.util.concurrent.TimeUnit.{HOURS, MINUTES, SECONDS}

import zio.Config

import resourceserver.config.SettingReader
import resourceserver.model.{HttpsUrl, NonNegativeDuration}

/**
  * @param uri
  *   the `jwks_uri` of the authorization server. From our own configuration, and not from a
  *   document of another side, so any address is allowed
  * @param refreshInterval
  *   how soon a key that was withdrawn stops being accepted
  * @param maxAge
  *   how long the keys are used when they cannot be loaded again. After that every token is
  *   refused, because one of the keys may have been withdrawn
  * @param reloadCooldown
  *   the shortest time between two loads because of an unknown `kid`, which anybody can send
  */
final case class SigningKeyConfig(
    uri: HttpsUrl,
    refreshInterval: NonNegativeDuration = NonNegativeDuration(5, MINUTES),
    maxAge: NonNegativeDuration = NonNegativeDuration(1, HOURS),
    reloadCooldown: NonNegativeDuration = NonNegativeDuration(30, SECONDS),
    maxConcurrentWaiters: Int = 100
)

object SigningKeyConfig {

  val config: Config[SigningKeyConfig] =
    SettingReader.text("JWKS_URI")(HttpsUrl.either).map(SigningKeyConfig(_))

}
