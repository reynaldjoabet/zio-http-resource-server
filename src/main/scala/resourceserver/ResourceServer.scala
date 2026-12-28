package resourceserver

import java.util.concurrent.TimeUnit.SECONDS

import zio.*
import zio.http.{Client, ClientSSLConfig, Server}

import resourceserver.client.introspection.*
import resourceserver.client.keys.*
import resourceserver.config.*
import resourceserver.config.dpop.*
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.config.keys.SigningKeyConfig
import resourceserver.http.error.RefusalLog
import resourceserver.http.health.{HealthRoutes, ReadinessDrain}
import resourceserver.http.metadata.MetadataRoutes
import resourceserver.http.metrics.MetricsServer
import resourceserver.http.middleware.{
  AuthMiddleware,
  LargeAnswerMiddleware,
  RequestIdMiddleware,
  RequestLimitMiddleware,
  RequestMetricsMiddleware,
  RouteLimitsMiddleware,
  SecurityHeadersMiddleware
}
import resourceserver.http.ApiDefinition
import resourceserver.infra.*
import resourceserver.model.{ByteLimit, Environment, Port, PositiveDuration}
import resourceserver.model.database.*
import resourceserver.model.error.*
import resourceserver.model.jose.SignatureProvider
import resourceserver.repository.dpop.*
import resourceserver.repository.keys.*
import resourceserver.service.*
import resourceserver.service.dpop.*
import resourceserver.service.introspection.*
import resourceserver.service.token.*

/**
  * Puts the parts of the server together, around the API of an application.
  */
object ResourceServer {

  private val IdleTimeout: Duration = 30.seconds
  private val MaxBodyBytes: Int     = 64 * 1024
  // Where zio-http itself stops reading headers. Far above our own limit and what proxies let through, because
  // zio-http (3.12.1) never answers again on a connection on which that happened, although it leaves it open. A proxy
  // would send the requests of other clients there
  private val NettyMaxHeaderBytes: Int = 128 * 1024

  // For the keys and the introspection answers. Shorter than the request's own limit
  private val HttpCallTimeout: PositiveDuration = PositiveDuration(3, SECONDS)
  private val MaxAnswerBytes: ByteLimit         = ByteLimit(256 * 1024)

  /**
    * Serves until it is interrupted. Fails before it listens when the keys, the database or its
    * table cannot be reached.
    *
    * @param api
    *   makes the routes of the application, before the server listens. Its scope closes after the
    *   last request and before the database. It gets the connections that the used proofs share, or
    *   None when those are kept in memory
    * @param trustedCertificates
    *   the certificates to trust for the authorization server
    * @param onListening
    *   gets the port once requests are answered
    * @param onMetricsListening
    *   gets the port of the metrics, which are there before the API and longer than it
    */
  def run(
      config: ServerConfig,
      api: Option[CommonDatabase] => ZIO[Scope, Throwable, ApiDefinition],
      trustedCertificates: ClientSSLConfig = ClientSSLConfig.FromSystemTrustStore,
      onListening: Port => UIO[Unit] = _ => ZIO.unit,
      onMetricsListening: Port => UIO[Unit] = _ => ZIO.unit
  ): IO[StartupFailure, Nothing] =
    ZIO.scoped(
      logWarnings(config) *> logSlowSignatures *>
        MetricsServer
          .start(config.metrics)
          .mapError(StartupFailure("Metrics server", _))
          .flatMap(onMetricsListening) *>
        serveApi(config, api, trustedCertificates, onListening)
    )

  private def serveApi(
      config: ServerConfig,
      api: Option[CommonDatabase] => ZIO[Scope, Throwable, ApiDefinition],
      trustedCertificates: ClientSSLConfig,
      onListening: Port => UIO[Unit]
  ): IO[StartupFailure, Nothing] =
    serve(config, api, onListening).provide(
      ZLayer.succeed(config.accessToken),
      ZLayer.succeed(config.signingKey),
      ZLayer.succeed(config.introspection),
      ZLayer.succeed(config.dpopNonce),
      ZLayer.succeed(DpopProofConfig()),
      CommonHttpClient.verifying(trustedCertificates).mapError(StartupFailure("HTTP client", _)),
      httpClient,
      signingKeyClient,
      introspectionClient,
      RemoteSigningKeyRepository.layer.mapError(StartupFailure("Signing keys", _)),
      database(config.proofStore).mapError(StartupFailure("Database", _)),
      ClientAssertionService.layer,
      IntrospectionService.layer,
      DpopNonceService.layer,
      DpopProofVerifier.layer,
      AccessTokenVerifier.layer,
      RequestVerifier.layer
    )

  private def serve(
      config: ServerConfig,
      api: Option[CommonDatabase] => ZIO[Scope, Throwable, ApiDefinition],
      onListening: Port => UIO[Unit]
  ): ZIO[RequestVerifier & Option[CommonDatabase], StartupFailure, Nothing] = ZIO.scoped {
    for {
      database               <- ZIO.service[Option[CommonDatabase]]
      definition             <- api(database).mapError(StartupFailure("API", _))
      requestVerifier        <- ZIO.service[RequestVerifier]
      requestLimitMiddleware <- RequestLimitMiddleware.make(config.requestLimit)
      largeAnswerMiddleware  <- LargeAnswerMiddleware.make(config.unsentLimit)
      refusalLog             <- RefusalLog.make
      metadataRoutes          = MetadataRoutes(
                         config.publicUrl,
                         config.accessToken.issuer,
                         definition.scopes
                       )
      protectedRoutes =
        definition.routes(
          AuthMiddleware(
            requestVerifier,
            config.publicUrl,
            metadataRoutes.metadataUrl,
            refusalLog
          )
        )
      never <- ReadinessDrain
                 .serve(Duration.fromScala(config.drainTime), onListening)(draining =>
                   HealthRoutes.routes(draining) ++ SecurityHeadersMiddleware.withSecurityHeaders(
                     RequestIdMiddleware.withRequestId(
                       // Around the limits, so that what they refuse is measured too
                       RequestMetricsMiddleware.withMetrics(
                         largeAnswerMiddleware.limitUnsent(
                           RouteLimitsMiddleware.withLimits(
                             protectedRoutes,
                             requestLimitMiddleware,
                             cheapRoutes = metadataRoutes.routes
                           )
                         )
                       )
                     )
                   )
                 )
                 .provideLayer(ZLayer.succeed(settings(config)) >>> Server.live)
                 .mapError(StartupFailure("Server", _))
    } yield never
  }

  private val httpClient: URLayer[Client, CommonHttpClient] =
    ZLayer.fromFunction(CommonHttpClient(_: Client, HttpCallTimeout, MaxAnswerBytes))

  private val signingKeyClient: URLayer[CommonHttpClient & SigningKeyConfig, SigningKeyClient] =
    ZLayer {
      for {
        httpClient <- ZIO.service[CommonHttpClient]
        config     <- ZIO.service[SigningKeyConfig]
      } yield SigningKeyClient(httpClient, config.uri)
    }

  private val introspectionClient: URLayer[
    CommonHttpClient & IntrospectionConfig & ClientAssertionService,
    IntrospectionClient
  ] =
    ZLayer {
      for {
        httpClient       <- ZIO.service[CommonHttpClient]
        config           <- ZIO.service[IntrospectionConfig]
        assertionService <- ZIO.service[ClientAssertionService]
      } yield IntrospectionClient(httpClient, config.uri, assertionService.create)
    }

  private def database(
      config: ProofStoreConfig
  ): TaskLayer[UsedProofRepository & Option[CommonDatabase]] =
    config match {
      case ProofStoreConfig.Postgres(database) =>
        ZLayer.scoped(CommonDatabase.scoped(database)) >>>
          (PostgresUsedProofRepository.layer ++
            ZLayer.fromFunction((shared: CommonDatabase) => Option(shared)))
      case ProofStoreConfig.Memory =>
        InMemoryUsedProofRepository.layer ++ ZLayer.succeed(Option.empty[CommonDatabase])
    }

  /**
    * What was allowed on purpose, but is risky.
    */
  private def logWarnings(config: ServerConfig): UIO[Unit] =
    ZIO
      .logWarning("Settings that are not safe in production are allowed (ENVIRONMENT=development)")
      .when(config.environment == Environment.Development) *>
      (config.proofStore match {
        case ProofStoreConfig.Memory =>
          ZIO.logWarning(
            "Used proofs are kept in memory (PROOF_STORE=memory): for development only, because another server would accept them again"
          )
        case ProofStoreConfig.Postgres(database) =>
          ZIO
            .logWarning("The connection to the database is not encrypted (DATABASE_TLS=disabled)")
            .when(database.tls == DatabaseTls.Disabled)
            .unit
      })

  private val logSlowSignatures: UIO[Unit] =
    ZIO
      .logWarning("The native crypto library is not used, so signatures are checked slowly")
      .when(SignatureProvider.native.isEmpty)
      .unit

  private def settings(config: ServerConfig): Server.Config =
    Server.Config.default
      .binding(config.host, config.port)
      .disableRequestStreaming(MaxBodyBytes)
      .maxHeaderSize(NettyMaxHeaderBytes)
      .idleTimeout(IdleTimeout)
      .gracefulShutdownTimeout(ShutdownLimit.RequestsInFlight)

}
