package resourceserver.config

import java.util.Base64

import zio.*
import zio.test.*

import resourceserver.config.dpop.ProofStoreConfig
import resourceserver.model.{Environment, NonNegativeDuration}
import resourceserver.model.database.DatabaseTls
import resourceserver.model.jose.{AudienceMember, JwsAlgorithm, SignatureAlgorithms}
import resourceserver.testkit.TestCredentials.{serverKey, serverRSAKey}

object ServerConfigSpec extends ZIOSpecDefault {

  private given CanEqual[LogLevel, LogLevel] = CanEqual.derived

  private val nonceKey = Base64.getEncoder.encodeToString(Array.tabulate(32)(n => (n * 7).toByte))

  private val valid = Map(
    "PUBLIC_URL"         -> "https://api.example",
    "ISSUER"             -> "https://as.example",
    "AUDIENCE"           -> "https://api.example",
    "JWKS_URI"           -> "https://as.example/jwks",
    "INTROSPECTION_URI"  -> "https://as.example/introspect",
    "CLIENT_ID"          -> "api",
    "CLIENT_PRIVATE_KEY" -> serverKey.toJSONString,
    "DPOP_NONCE_KEY"     -> nonceKey,
    "DATABASE_HOST"      -> "db.internal",
    "DATABASE_NAME"      -> "api",
    "DATABASE_USER"      -> "api",
    "DATABASE_PASSWORD"  -> "correct, horse"
  )

  /**
    * Through the variables of the system, as in production.
    */
  private def load(settings: Map[String, String]) =
    ZIO.foreachDiscard(settings)((name, value) => TestSystem.putEnv(name, value)) *>
      ServerConfig.load(ConfigProvider.fromEnv())

  private def problems(settings: Map[String, String]) =
    ServerConfig.load(ConfigProvider.fromMap(settings)).flip.map(SettingReader.describeErrors)

  def spec = suite("ServerConfig")(
    test("request id source defaults to the request header and rejects unknown modes") {
      def source(values: Map[String, String]) =
        ServerConfig.load(ConfigProvider.fromMap(values)).map(_.requestIdSource)
      for {
        default   <- source(valid)
        fallback  <- source(valid.updated("REQUEST_ID_SOURCE", "request-id-or-correlation-id"))
        generated <- source(valid.updated("REQUEST_ID_SOURCE", "generate"))
        errors    <- problems(valid.updated("REQUEST_ID_SOURCE", "unknown"))
      } yield assertTrue(
        default == RequestIdSource.RequestId,
        fallback == RequestIdSource.RequestIdOrCorrelationId,
        generated == RequestIdSource.Generate,
        errors.exists(_._1 == "REQUEST_ID_SOURCE")
      )
    },
    test("database timeouts must survive conversion to whole milliseconds") {
      ConfigProvider.fromMap(valid).load(database.DatabaseConfig.config).map { db =>
        def accepts(timeout: NonNegativeDuration): Boolean =
          scala.util.Try(db.copy(callTimeout = timeout)).isSuccess
        assertTrue(
          !accepts(NonNegativeDuration(0, java.util.concurrent.TimeUnit.MILLISECONDS)),
          !accepts(NonNegativeDuration(999, java.util.concurrent.TimeUnit.MICROSECONDS)),
          accepts(NonNegativeDuration(1, java.util.concurrent.TimeUnit.MILLISECONDS))
        )
      }
    },
    test("reads the settings, with safe defaults") {
      load(valid).map(serverConfig =>
        assertTrue(
          serverConfig.port == 8080,
          serverConfig.metrics.host == "127.0.0.1",
          serverConfig.metrics.port == 9464,
          serverConfig.maxConcurrentRequestsPerClient.isEmpty,
          serverConfig.shutdownDrainDuration.toSeconds == 5L,
          serverConfig.environment == Environment.Production,
          serverConfig.logLevel == LogLevel.Info,
          serverConfig.accessToken.issuer == "https://as.example",
          serverConfig.introspection.cacheTtl.toSeconds == 10L,
          serverConfig.introspection.assertionAudience.isEmpty,
          serverConfig.proofStore match {
            case ProofStoreConfig.Postgres(databaseConfig) =>
              databaseConfig.tls == DatabaseTls.Verified && databaseConfig.password.stringValue == "correct, horse" &&
              databaseConfig.callTimeout.toSeconds == 2L // only tests have more
            case ProofStoreConfig.Memory => false
          }
        )
      )
    },
    test("reads the settings that have a default") {
      load(
        valid ++ Map(
          "PORT"                               -> "9000",
          "METRICS_HOST"                       -> "0.0.0.0",
          "METRICS_PORT"                       -> "9001",
          "SHUTDOWN_DRAIN_SECONDS"             -> "0",
          "INTROSPECTION_CACHE_SECONDS"        -> "0",
          "MAX_CONCURRENT_REQUESTS"            -> "5",
          "MAX_CONCURRENT_REQUESTS_PER_CLIENT" -> "3",
          "MAX_UNSENT_BYTES"                   -> "6",
          "CLIENT_PRIVATE_KEY"                 -> serverRSAKey.toJSONString,
          "CLIENT_ASSERTION_AUDIENCE"          -> "https://as.example/introspect",
          "DPOP_NONCE_PREVIOUS_KEY"            -> nonceKey,
          "NETTY_THREADS"                      -> "2",
          "PROOF_CLEANUP_BATCHES"              -> "12",
          "LOG_LEVEL"                          -> "DEBUG"
        )
      ).map(serverConfig =>
        assertTrue(
          serverConfig.port == 9000,
          serverConfig.metrics.host == "0.0.0.0",
          serverConfig.metrics.port == 9001,
          serverConfig.shutdownDrainDuration.toSeconds == 0L,
          serverConfig.introspection.cacheTtl.toSeconds == 0L,
          serverConfig.introspection.assertionAudience.contains(
            AudienceMember("https://as.example/introspect")
          ),
          serverConfig.maxConcurrentRequests == 5,
          serverConfig.maxConcurrentRequestsPerClient.exists(_ == 3),
          serverConfig.maxUnsentResponseBytes == 6,
          serverConfig.dpopNonce.previousKey.isDefined,
          serverConfig.nettyThreads.contains(2),
          serverConfig.maxProofCleanupBatches == 12,
          serverConfig.logLevel == LogLevel.Debug
        )
      )
    },
    test("accepts what FAPI 2.0 allows, unless told to accept less") {
      for {
        usual  <- load(valid)
        strict <- load(
                    valid ++ Map(
                      "ACCESS_TOKEN_ALGORITHMS" -> "PS256",
                      "DPOP_ALGORITHMS"         -> "PS256, ES256,PS256"
                    )
                  )
      } yield assertTrue(
        usual.accessToken.algorithms == SignatureAlgorithms.Fapi2,
        usual.dpopProof.algorithms == SignatureAlgorithms.Fapi2,
        strict.accessToken.algorithms == List(JwsAlgorithm.PS256),
        strict.dpopProof.algorithms == List(JwsAlgorithm.PS256, JwsAlgorithm.ES256)
      )
    },
    test("names every setting that is missing") {
      problems(Map.empty).map(settingErrors =>
        assertTrue(
          settingErrors.map((name, _) => name).toSet == valid.keySet,
          settingErrors.forall((_, problem) => problem == "Is not set")
        )
      )
    },
    test("refuses each mistyped setting by name, without its value, and uses no default for it") {
      val wrong = List(
        "PUBLIC_URL"              -> "https://api.example/",
        "PUBLIC_URL"              -> "http://api.example",
        "ISSUER"                  -> "http://as.example",
        "AUDIENCE"                -> "",
        "JWKS_URI"                -> "http://as.example/jwks",
        "INTROSPECTION_URI"       -> "as.example",
        "CLIENT_ID"               -> "a:%",
        "CLIENT_PRIVATE_KEY"      -> serverKey.toPublicJWK.toJSONString,
        "DPOP_NONCE_KEY"          -> "c2VjcmV0LXZhbHVl",
        "DPOP_NONCE_PREVIOUS_KEY" -> "secret-value",
        "DATABASE_HOST"           -> "db?ssl=false",
        "DATABASE_PORT"           -> "70000",
        "DATABASE_TLS"            -> "Disabled",
        "DATABASE_POOL_SIZE"      -> "0",
        "HOST"                    -> "a b",
        "PORT"                    -> "80a",
        "METRICS_HOST"            -> "a b",
        "METRICS_PORT"            -> "99999",
        // The default of PORT
        "METRICS_PORT"                       -> "8080",
        "MAX_CONCURRENT_REQUESTS"            -> "-1",
        "MAX_CONCURRENT_REQUESTS_PER_CLIENT" -> "0",
        "MAX_UNSENT_BYTES"                   -> "64MB",
        "SHUTDOWN_DRAIN_SECONDS"             -> "5s",
        "INTROSPECTION_CACHE_SECONDS"        -> "3600",
        "CLIENT_ASSERTION_AUDIENCE"          -> "",
        "NETTY_THREADS"                      -> "0",
        "NETTY_THREADS"                      -> "257",
        "PROOF_CLEANUP_BATCHES"              -> "0",
        "PROOF_CLEANUP_BATCHES"              -> "10001",
        "LOG_LEVEL"                          -> "verbose",
        "ACCESS_TOKEN_ALGORITHMS"            -> "",
        "ACCESS_TOKEN_ALGORITHMS"            -> "RS256",
        "ACCESS_TOKEN_ALGORITHMS"            -> "PS256,none",
        "DPOP_ALGORITHMS"                    -> "PS256,,ES256",
        "DPOP_ALGORITHMS"                    -> "ps256",
        "PROOF_STORE"                        -> "Memory",
        "ENVIRONMENT"                        -> "dev"
      )
      ZIO
        .foreach(wrong)((name, value) =>
          problems(valid.updated(name, value)).map(settingErrors =>
            assertTrue(
              settingErrors.map((name, _) => name) == List(name),
              // Shorter ones can be part of the message by chance
              value.length < 6 || !settingErrors.exists((_, problem) => problem.contains(value))
            )
          )
        )
        .map(_.reduce(_ && _))
    },
    test("traces nothing unless TRACES_URL is set, and then 5% of the requests") {
      val tracesUrl                            = "TRACES_URL" -> "http://otel-collector:4318/v1/traces"
      def tracing(settings: (String, String)*) =
        ServerConfig.load(ConfigProvider.fromMap(valid ++ settings)).map(_.tracing)
      for {
        off     <- tracing("TRACES_SAMPLE_PERCENT" -> "50")
        on      <- tracing(tracesUrl)
        changed <-
          tracing(tracesUrl, "TRACES_SAMPLE_PERCENT" -> "50", "TRACES_SERVICE_NAME" -> "pay")
        mistakes <- ZIO.foreach(
                      List(
                        "TRACES_URL"            -> "otel-collector:4318",
                        "TRACES_URL"            -> "http://user:secret@collector/v1/traces",
                        "TRACES_URL"            -> "http://collector/v1/traces?key=secret",
                        "TRACES_SAMPLE_PERCENT" -> "0",
                        "TRACES_SAMPLE_PERCENT" -> "101",
                        "TRACES_SERVICE_NAME"   -> "my api"
                      )
                    )((name, value) => problems(valid + tracesUrl + (name -> value)).map(name -> _))
      } yield assertTrue(
        off.isEmpty,
        on.exists(config => config.samplePercent.ratio == 0.05),
        on.exists(config => config.serviceName == "resource-server"),
        changed.exists(config => config.samplePercent.ratio == 0.5 && config.serviceName == "pay"),
        mistakes.forall((name, found) => found.map((setting, _) => setting) == List(name)),
        !mistakes.toString.contains("secret")
      )
    },
    test("finds all mistakes at once") {
      problems(valid - "ISSUER" + ("PORT" -> "x") + ("DATABASE_PORT" -> "x")).map(settingErrors =>
        assertTrue(
          settingErrors.map((name, _) => name).toSet == Set("ISSUER", "PORT", "DATABASE_PORT")
        )
      )
    },
    test("keeps the used proofs in memory and unencrypted database TLS only in development") {
      for {
        refusedMemory <- problems(valid + ("PROOF_STORE" -> "memory"))
        refusedTls    <- problems(valid + ("DATABASE_TLS" -> "disabled"))
        allowedTls    <-
          load(valid ++ Map("DATABASE_TLS" -> "disabled", "ENVIRONMENT" -> "development"))
        allowedMemory <- load(
                           valid.filterNot((name, _) => name.startsWith("DATABASE")) ++
                             Map("PROOF_STORE" -> "memory", "ENVIRONMENT" -> "development")
                         )
      } yield assertTrue(
        refusedMemory.map((name, _) => name) == List("PROOF_STORE"),
        refusedTls.map((name, _) => name) == List("DATABASE_TLS"),
        allowedMemory.proofStore == ProofStoreConfig.Memory,
        allowedTls.proofStore match {
          case ProofStoreConfig.Postgres(db) => db.tls == DatabaseTls.Disabled
          case _                             => false
        }
      )
    },
    test("does not print secrets") {
      load(valid).map { serverConfig =>
        val text = serverConfig.toString
        assertTrue(
          !text.contains(nonceKey),
          !text.contains("horse"),
          !text.contains(serverKey.getD.toString)
        )
      }
    },
    test("the whole shutdown is limited to less than what Kubernetes waits") {
      assertTrue(
        ShutdownConfig.gracefulShutdownTimeout(Map.empty).toSeconds == 28L,
        ShutdownConfig
          .gracefulShutdownTimeout(Map("SHUTDOWN_DRAIN_SECONDS" -> "0"))
          .toSeconds == 23L,
        ShutdownConfig
          .gracefulShutdownTimeout(Map("SHUTDOWN_DRAIN_SECONDS" -> "x"))
          .toSeconds == 28L
      )
    },
    test("reads LOG_LEVEL for bootstrap before configuration is loaded") {
      assertTrue(
        LogLevelConfig.bootstrapLevel(Map.empty) == LogLevel.Info,
        LogLevelConfig.bootstrapLevel(Map("LOG_LEVEL" -> "DEBUG")) == LogLevel.Debug,
        LogLevelConfig.bootstrapLevel(Map("LOG_LEVEL" -> "warn")) == LogLevel.Warning,
        LogLevelConfig.bootstrapLevel(Map("LOG_LEVEL" -> "error")) == LogLevel.Error,
        LogLevelConfig.bootstrapLevel(Map("LOG_LEVEL" -> "unknown")) == LogLevel.Info
      )
    }
  )

}
