package resourceserver.config

import zio.{Config, ConfigProvider, IO, LogLevel}

import resourceserver.config.database.DatabaseConfig
import resourceserver.config.dpop.{DpopNonceConfig, DpopProofConfig, ProofStoreConfig}
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.config.keys.SigningKeyConfig
import resourceserver.config.metrics.MetricsConfig
import resourceserver.config.token.AccessTokenConfig
import resourceserver.config.tracing.TracingConfig
import resourceserver.model.{
  BindHost,
  ByteLimit,
  ConcurrentRequestLimit,
  Environment,
  NonNegativeDuration,
  Port,
  PublicUrl
}
import resourceserver.model.database.DatabaseTls

/**
  * @param maxConcurrentRequests
  *   how many requests are worked on at the same moment. A starting value and not measured
  * @param maxUnsentResponseBytes
  *   how much of large answers can wait in memory for slow clients, all together. A larger answer
  *   is never sent
  * @param shutdownDrainDuration
  *   how long the server still answers after it says that it is not ready
  * @param tracing
  *   None traces nothing
  */
final case class ServerConfig(
    host: BindHost,
    port: Port,
    publicUrl: PublicUrl,
    maxConcurrentRequests: ConcurrentRequestLimit,
    maxUnsentResponseBytes: ByteLimit,
    shutdownDrainDuration: NonNegativeDuration,
    metrics: MetricsConfig,
    accessToken: AccessTokenConfig,
    signingKey: SigningKeyConfig,
    introspection: IntrospectionConfig,
    dpopNonce: DpopNonceConfig,
    proofStore: ProofStoreConfig,
    environment: Environment,
    logLevel: LogLevel = LogLevel.Info,
    maxProofCleanupBatches: Int = 200,
    nettyThreads: Option[Int] = None,
    maxConcurrentRequestsPerClient: Option[ConcurrentRequestLimit] = None,
    tracing: Option[TracingConfig] = None,
    dpopProof: DpopProofConfig = DpopProofConfig(),
    requestIdSource: RequestIdSource = RequestIdSource.RequestId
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
              .invalidSetting("PROOF_STORE", "Should be postgres, unless ENVIRONMENT=development")
          )
        case store => Right(store)
      }
      .switch(
        ProofStore.Postgres -> DatabaseConfig.config.mapOrFail {
          case found
              if found.tls == DatabaseTls.Disabled && environment == Environment.Production =>
            Left(
              SettingReader
                .invalidSetting(
                  "DATABASE_TLS",
                  "Should be verified, unless ENVIRONMENT=development"
                )
            )
          case found => Right(ProofStoreConfig.Postgres(found))
        },
        ProofStore.Memory -> Config.succeed(ProofStoreConfig.Memory)
      )

  /**
    * An application adds its own settings to this one with `++`.
    */
  val config: Config[ServerConfig] =
    (SettingReader.text("HOST")(BindHost.either).withDefault(BindHost("0.0.0.0")) ++
      SettingReader.number("PORT")(Port.either).withDefault(Port(8080)) ++
      SettingReader.text("PUBLIC_URL")(PublicUrl.either) ++
      SettingReader
        .number("MAX_CONCURRENT_REQUESTS")(ConcurrentRequestLimit.either)
        .withDefault(ConcurrentRequestLimit(200)) ++
      SettingReader
        .number("MAX_CONCURRENT_REQUESTS_PER_CLIENT")(ConcurrentRequestLimit.either)
        .optional ++
      SettingReader
        .number("MAX_UNSENT_BYTES")(ByteLimit.either)
        .withDefault(ByteLimit(64 * 1024 * 1024)) ++
      ShutdownConfig.drain ++
      MetricsConfig.config ++
      AccessTokenConfig.config ++
      SigningKeyConfig.config ++
      IntrospectionConfig.config ++
      DpopNonceConfig.config ++
      LogLevelConfig.config ++
      SettingReader
        .number("PROOF_CLEANUP_BATCHES")(count =>
          Either.cond(count >= 1 && count <= 10000, count, "Should be between 1 and 10000")
        )
        .withDefault(200) ++
      SettingReader
        .number("NETTY_THREADS")(count =>
          Either.cond(count >= 1 && count <= 256, count, "Should be between 1 and 256")
        )
        .optional ++
      TracingConfig.config ++
      DpopProofConfig.config ++
      RequestIdSource.config ++
      environment.switch(
        Environment.Production -> proofStore(Environment.Production)
          .map(_ -> Environment.Production),
        Environment.Development -> proofStore(Environment.Development)
          .map(_ -> Environment.Development)
      ))
      .map {
        case (
              host,
              port,
              url,
              limit,
              perClientLimit,
              unsent,
              drain,
              metricsConfig,
              accessTokenConfig,
              signingKeyConfig,
              introspection,
              dpopNonceConfig,
              logLevel,
              cleanupBatches,
              nettyThreads,
              tracingConfig,
              dpopProofConfig,
              requestIdSource,
              (proofStoreConfig, environment)
            ) =>
          ServerConfig(
            host,
            port,
            url,
            limit,
            unsent,
            drain,
            metricsConfig,
            accessTokenConfig,
            signingKeyConfig,
            introspection,
            dpopNonceConfig,
            proofStoreConfig,
            environment,
            logLevel,
            cleanupBatches,
            nettyThreads,
            perClientLimit,
            tracingConfig,
            dpopProofConfig,
            requestIdSource
          )
      }
      .mapOrFail(serverConfig =>
        // 0 is a free port, and the system never chooses the same one twice
        if (serverConfig.port == serverConfig.metrics.port && serverConfig.port != 0)
          Left(
            SettingReader
              .invalidSetting(MetricsConfig.PortSetting, "Should not be the same as PORT")
          )
        else Right(serverConfig)
      )

}
