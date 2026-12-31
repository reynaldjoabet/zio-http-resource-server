package resourceserver.config.introspection

import java.util.concurrent.TimeUnit.SECONDS

import zio.Config

import resourceserver.config.SettingReader
import resourceserver.model.{ClientId, HttpsUrl, NonNegativeDuration}
import resourceserver.model.introspection.ClientSigningKey
import resourceserver.model.jose.{AudienceMember, Subject}

/**
  * @param uri
  *   the `introspection_endpoint` of the authorization server
  * @param clientId
  *   the name of this API there
  * @param cacheTtl
  *   how long an answer is used again, and so how late a revocation can take effect here. 0 asks
  *   for every request
  * @param cacheMaxUnits
  *   cache capacity in 2 KiB units. Each response consumes at least one unit
  * @param assertionAudience
  *   the `aud` of the `private_key_jwt` assertion. Defaults to `ISSUER` (FAPI 2.0), and can be set
  *   to the introspection endpoint URI for authorization servers that expect that
  */
final case class IntrospectionConfig(
    uri: HttpsUrl,
    clientId: ClientId,
    key: ClientSigningKey,
    cacheTtl: NonNegativeDuration = NonNegativeDuration(10, SECONDS),
    cacheMaxUnits: Int = 10_000,
    assertionAudience: Option[AudienceMember] = None,
    maxConcurrentWaiters: Int = 100
)

object IntrospectionConfig {

  val config: Config[IntrospectionConfig] =
    (SettingReader.text("INTROSPECTION_URI")(HttpsUrl.either) ++
      SettingReader.text("CLIENT_ID")(clientId) ++
      SettingReader.secret("CLIENT_PRIVATE_KEY")(ClientSigningKey.either) ++
      SettingReader
        .seconds("INTROSPECTION_CACHE_SECONDS", max = 60)
        .withDefault(NonNegativeDuration(10, SECONDS)) ++
      SettingReader
        .text("CLIENT_ASSERTION_AUDIENCE")(AudienceMember.either)
        .optional)
      .map((uri, clientId, key, cacheTtl, assertionAudience) =>
        IntrospectionConfig(uri, clientId, key, cacheTtl, assertionAudience = assertionAudience)
      )

  /**
    * It is also the `iss` and `sub` of the assertion, whose rule for ':' is stricter.
    */
  private def clientId(text: String): Either[String, ClientId] =
    ClientId.either(text).flatMap(id => Subject.either(id).map(_ => id))

}
