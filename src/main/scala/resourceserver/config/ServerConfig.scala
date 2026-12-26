package resourceserver.config

import zio.{Config, ConfigProvider, IO}

import resourceserver.config.database.DatabaseConfig
import resourceserver.config.dpop.{DpopNonceConfig, ProofStoreConfig}
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.config.keys.SigningKeyConfig
import resourceserver.config.token.AccessTokenConfig
import resourceserver.model.{Environment, HostName, Port, PositiveDuration, PublicUrl, RequestLimit}

/**
  * @param requestLimit
  *   how many requests are worked on at the same moment. A starting value and not measured
  * @param drainTime
  *   how long the server still answers after it says that it is not ready
  */
final case class ServerConfig(
    host: HostName,
    port: Port,
    publicUrl: PublicUrl,
    requestLimit: RequestLimit,
    drainTime: PositiveDuration,
    accessToken: AccessTokenConfig,
    signingKey: SigningKeyConfig,
    introspection: IntrospectionConfig,
    dpopNonce: DpopNonceConfig,
    proofStore: ProofStoreConfig
)

object ServerConfig {

  /**
    * Everything the server reads from its environment. All mistakes are found at once.
    */
  def load(provider: ConfigProvider): IO[Config.Error, ServerConfig] = provider.load(config)

  private val environment: Config[Environment] =
    SettingReader
      .oneOf("ENVIRONMENT")(
        "production"  -> Environment.Production,
        "development" -> Environment.Development
      )
      .withDefault(Environment.Production)

  private enum ProofStore derives CanEqual {
    case Postgres, Memory
  }

  private def proofStore(environment: Environment): Config[ProofStoreConfig] =
    SettingReader
      .oneOf("PROOF_STORE")("postgres" -> ProofStore.Postgres, "memory" -> ProofStore.Memory)
      .withDefault(ProofStore.Postgres)
      .mapOrFail {
        case ProofStore.Memory if environment == Environment.Production =>
          Left(
            SettingReader
              .refused("PROOF_STORE", "Should be postgres, unless ENVIRONMENT=development")
          )
        case store => Right(store)
      }
      .switch(
        ProofStore.Postgres -> DatabaseConfig.config.map(ProofStoreConfig.Postgres(_)),
        ProofStore.Memory   -> Config.succeed(ProofStoreConfig.Memory)
      )

  private val config: Config[ServerConfig] =
    (SettingReader.text("HOST")(HostName.either).withDefault(HostName("0.0.0.0")) ++
      SettingReader.number("PORT")(Port.either).withDefault(Port(8080)) ++
      SettingReader.text("PUBLIC_URL")(PublicUrl.either) ++
      SettingReader
        .number("MAX_CONCURRENT_REQUESTS")(RequestLimit.either)
        .withDefault(RequestLimit(200)) ++
      ShutdownLimit.drain ++
      AccessTokenConfig.config ++
      SigningKeyConfig.config ++
      IntrospectionConfig.config ++
      DpopNonceConfig.config ++
      environment.switch(
        Environment.Production  -> proofStore(Environment.Production),
        Environment.Development -> proofStore(Environment.Development)
      )).map(ServerConfig.apply)

}
