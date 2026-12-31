package resourceserver.config.dpop

import java.util.concurrent.TimeUnit.{MINUTES, SECONDS}

import zio.Config

import resourceserver.config.SettingReader
import resourceserver.model.dpop.DpopNonceKey
import resourceserver.model.NonNegativeDuration

/**
  * @param key
  *   the same on every server, because a nonce of one is sent to another
  * @param previousKey
  *   still accepted. To change the key: first make the new one the previous key everywhere, then
  *   swap the two, and remove the old one after the lifetime
  * @param lifetime
  *   how long a nonce is accepted, and so how long before its use a proof can be made
  * @param clockSkew
  *   how far in the future a nonce may have been made, by another server whose clock is ahead
  */
final case class DpopNonceConfig(
    key: DpopNonceKey,
    previousKey: Option[DpopNonceKey] = None,
    lifetime: NonNegativeDuration = NonNegativeDuration(5, MINUTES),
    clockSkew: NonNegativeDuration = NonNegativeDuration(5, SECONDS)
)

object DpopNonceConfig {

  val config: Config[DpopNonceConfig] =
    (SettingReader.secret("DPOP_NONCE_KEY")(DpopNonceKey.either) ++
      SettingReader.secret("DPOP_NONCE_PREVIOUS_KEY")(DpopNonceKey.either).optional)
      .map(DpopNonceConfig(_, _))

}
