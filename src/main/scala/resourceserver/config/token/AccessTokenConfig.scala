package resourceserver.config.token

import java.util.concurrent.TimeUnit.SECONDS

import zio.Config

import resourceserver.config.SettingReader
import resourceserver.model.{Issuer, NonNegativeDuration}
import resourceserver.model.jose.{AudienceMember, SignatureAlgorithms}

/**
  * @param issuer
  *   the authorization server. Only its tokens are accepted
  * @param audience
  *   the name of this API in the `aud` of a token
  * @param clockSkew
  *   how far the clocks of the two servers may be apart. 10 seconds is what FAPI 2.0 section 5.3.2
  *   has authorization servers accept; using it here as well is our own choice
  * @param algorithms
  *   those that a token may be signed with
  */
final case class AccessTokenConfig(
    issuer: Issuer,
    audience: AudienceMember,
    clockSkew: NonNegativeDuration = NonNegativeDuration(10, SECONDS),
    algorithms: SignatureAlgorithms = SignatureAlgorithms.Fapi2
)

object AccessTokenConfig {

  val config: Config[AccessTokenConfig] =
    (SettingReader.text("ISSUER")(Issuer.either) ++
      SettingReader.text("AUDIENCE")(AudienceMember.either) ++
      SettingReader
        .text("ACCESS_TOKEN_ALGORITHMS")(SignatureAlgorithms.parse)
        .withDefault(SignatureAlgorithms.Fapi2)).map((issuer, audience, algorithms) =>
      AccessTokenConfig(issuer, audience, algorithms = algorithms)
    )

}
