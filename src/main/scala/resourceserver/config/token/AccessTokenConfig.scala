package resourceserver.config.token

import java.util.concurrent.TimeUnit.SECONDS

import zio.Config

import resourceserver.config.SettingReader
import resourceserver.model.{Issuer, NonNegativeDuration}
import resourceserver.model.jose.AudienceMember

/**
  * @param issuer
  *   the authorization server. Only its tokens are accepted
  * @param audience
  *   the name of this API in the `aud` of a token
  * @param clockSkew
  *   how far the clocks of the two servers may be apart. 10 seconds is what FAPI 2.0 section 5.3.2
  *   has authorization servers accept; using it here as well is our own choice
  */
final case class AccessTokenConfig(
    issuer: Issuer,
    audience: AudienceMember,
    clockSkew: NonNegativeDuration = NonNegativeDuration(10, SECONDS)
)

object AccessTokenConfig {

  val config: Config[AccessTokenConfig] =
    (SettingReader.text("ISSUER")(Issuer.either) ++
      SettingReader.text("AUDIENCE")(AudienceMember.either)).map(AccessTokenConfig(_, _))

}
