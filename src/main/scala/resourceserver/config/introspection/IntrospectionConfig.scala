package resourceserver.config.introspection

import java.util.concurrent.TimeUnit.SECONDS

import zio.Config

import resourceserver.config.SettingReader
import resourceserver.model.{ClientId, HttpsUrl, PositiveDuration}
import resourceserver.model.introspection.ClientSigningKey
import resourceserver.model.jose.Subject

/**
  * @param uri
  *   the `introspection_endpoint` of the authorization server
  * @param clientId
  *   the name of this API there
  * @param cacheTime
  *   how long an answer is used again, and so how late a revocation can take effect here. 0 asks
  *   for every request
  * @param cacheSize
  *   how many answers are kept
  */
final case class IntrospectionConfig(
    uri: HttpsUrl,
    clientId: ClientId,
    key: ClientSigningKey,
    cacheTime: PositiveDuration = PositiveDuration(10, SECONDS),
    cacheSize: Int = 10_000
)

object IntrospectionConfig {

  val config: Config[IntrospectionConfig] =
    (SettingReader.text("INTROSPECTION_URI")(HttpsUrl.either) ++
      SettingReader.text("CLIENT_ID")(clientId) ++
      SettingReader.secret("CLIENT_PRIVATE_KEY")(ClientSigningKey.either) ++
      SettingReader
        .seconds("INTROSPECTION_CACHE_SECONDS", max = 60)
        .withDefault(PositiveDuration(10, SECONDS)))
      .map((uri, clientId, key, cacheTime) => IntrospectionConfig(uri, clientId, key, cacheTime))

  /**
    * It is also the `iss` and `sub` of the assertion, whose rule for ':' is stricter.
    */
  private def clientId(text: String): Either[String, ClientId] =
    ClientId.either(text).flatMap(id => Subject.either(id).map(_ => id))

}
