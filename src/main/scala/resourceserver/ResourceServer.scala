package resourceserver

import java.util.concurrent.TimeUnit.SECONDS

import zio.*
import zio.http.{Client, ClientSSLConfig, Server}
import zio.http.netty.NettyConfig

import resourceserver.client.introspection.*
import resourceserver.client.keys.*
import resourceserver.config.*
import resourceserver.config.dpop.*
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.config.keys.SigningKeyConfig
import resourceserver.config.token.AccessTokenConfig
import resourceserver.http.{ApiDefinition, ApiRoutes, LargeBodyPolicy}
import resourceserver.http.error.AuthFailureLog
import resourceserver.http.health.{HealthRoutes, ReadinessDrain}
import resourceserver.http.metadata.MetadataRoutes
import resourceserver.http.metrics.MetricsServer
import resourceserver.http.middleware.{
  AuthMiddleware,
  BodyLimitMiddleware,
  ConcurrencyLimitMiddleware,
  LargeResponseMiddleware,
  RequestIdMiddleware,
  RequestMetricsMiddleware,
  RequestTracingMiddleware,
  SecurityHeadersMiddleware,
  ServerLimitsMiddleware
}
import resourceserver.infra.*
import resourceserver.model.{ByteLimit, ClientId, Environment, NonNegativeDuration, Port}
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
  // Where zio-http itself stops reading headers. Far above our own limit and what proxies let through, because
  // zio-http (3.12.1) never answers again on a connection on which that happened, although it leaves it open. A proxy
  // would send the requests of other clients there
  private val NettyMaxHeaderBytes: Int = 128 * 1024

  // For the keys and the introspection answers. Shorter than the request's own limit
  private val HttpCallTimeout: NonNegativeDuration = NonNegativeDuration(3, SECONDS)
  private val MaxResponseBytes: ByteLimit          = ByteLimit(256 * 1024)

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
      serverConfig: ServerConfig,
      api: Option[PostgresDatabase] => ZIO[Scope, Throwable, ApiDefinition],
      trustedCertificates: ClientSSLConfig = ClientSSLConfig.FromSystemTrustStore,
      onListening: Port => UIO[Unit] = _ => ZIO.unit,
      onMetricsListening: Port => UIO[Unit] = _ => ZIO.unit
  ): IO[StartupFailure, Nothing] =
    ZIO.scoped(
      logWarnings(serverConfig) *> warnIfNativeCryptoUnavailable *>
        MetricsServer
          .start(serverConfig.metrics)
          .mapError(StartupFailure("Metrics server", _))
          .flatMap(onMetricsListening) *>
        // Ends after the server, so that the last requests are sent too
        ZIO
          .foreach(serverConfig.tracing)(Tracing.scoped)
          .mapError(StartupFailure("Tracing", _))
          .flatMap(serveApi(serverConfig, api, trustedCertificates, onListening, _))
    )

  private def maxConcurrentWaiters(serverConfig: ServerConfig): Int =
    (serverConfig.maxConcurrentRequests / 2).max(1)

  private def serveApi(
      serverConfig: ServerConfig,
      api: Option[PostgresDatabase] => ZIO[Scope, Throwable, ApiDefinition],
      trustedCertificates: ClientSSLConfig,
      onListening: Port => UIO[Unit],
      tracing: Option[Tracing]
  ): IO[StartupFailure, Nothing] =
    serve(serverConfig, api, onListening, tracing).provide(
      ZLayer.succeed(serverConfig.accessToken),
      ZLayer.succeed(
        serverConfig.signingKey.copy(maxConcurrentWaiters = maxConcurrentWaiters(serverConfig))
      ),
      ZLayer.succeed(
        serverConfig.introspection.copy(maxConcurrentWaiters = maxConcurrentWaiters(serverConfig))
      ),
      ZLayer.succeed(serverConfig.dpopNonce),
      ZLayer.succeed(serverConfig.dpopProof),
      HttpClient.verifying(trustedCertificates).mapError(StartupFailure("HTTP client", _)),
      httpClient,
      signingKeyClient,
      introspectionClient,
      RemoteSigningKeyRepository.layer.mapError(StartupFailure("Signing keys", _)),
      proofStoreLayer(serverConfig.proofStore, serverConfig.maxProofCleanupBatches)
        .mapError(StartupFailure("Database", _)),
      ClientAssertionService.layer,
      DpopNonceService.layer,
      DpopProofVerifier.layer,
      AccessTokenVerifier.layer
    )

  private def serve(
      serverConfig: ServerConfig,
      api: Option[PostgresDatabase] => ZIO[Scope, Throwable, ApiDefinition],
      onListening: Port => UIO[Unit],
      tracing: Option[Tracing]
  ): ZIO[
    AccessTokenVerifier & DpopProofVerifier & IntrospectionClient & IntrospectionConfig &
      Option[PostgresDatabase],
    StartupFailure,
    Nothing
  ] = ZIO.scoped {
    for {
      database   <- ZIO.service[Option[PostgresDatabase]]
      definition <- api(database).mapError(StartupFailure("API", _))
      never      <- serveDefinition(serverConfig, definition, onListening, tracing)
                 .provideSome[
                   AccessTokenVerifier & DpopProofVerifier & IntrospectionClient &
                     IntrospectionConfig
                 ](
                   ZLayer.succeed(definition.tokenClaimsPolicy),
                   IntrospectionService.layer,
                   RequestVerifier.layer
                 )
    } yield never
  }

  private def serveDefinition(
      serverConfig: ServerConfig,
      definition: ApiDefinition,
      onListening: Port => UIO[Unit],
      tracing: Option[Tracing]
  ): ZIO[RequestVerifier, StartupFailure, Nothing] =
    for {
      requestVerifier            <- ZIO.service[RequestVerifier]
      concurrencyLimitMiddleware <-
        ConcurrencyLimitMiddleware.make(serverConfig.maxConcurrentRequests)
      perClientLimiter <- ZIO.foreach(serverConfig.maxConcurrentRequestsPerClient)(limit =>
                            KeyedConcurrencyLimiter.make[ClientId](limit)
                          )
      largeResponseMiddleware <- LargeResponseMiddleware.make(serverConfig.maxUnsentResponseBytes)
      authFailureLog          <- AuthFailureLog.make
      metadataUrl              = MetadataRoutes.metadataUrl(serverConfig.publicUrl)
      protectedRoutes          =
        definition.routes(
          AuthMiddleware(
            requestVerifier,
            serverConfig.publicUrl,
            metadataUrl,
            authFailureLog,
            logResponsesAtInfo = serverConfig.logLevel.ordinal <= LogLevel.Info.ordinal,
            perClientLimiter = perClientLimiter,
            dpopAlgorithms = serverConfig.dpopProof.algorithms
          )
        )
      metadataRoutes = MetadataRoutes(
                         serverConfig.publicUrl,
                         serverConfig.accessToken.issuer,
                         definition.resolvedScopes(protectedRoutes.scopes),
                         serverConfig.dpopProof.algorithms
                       )
      withBodyLimit = definition.largeBodies.fold(identity[ApiRoutes])(
                        BodyLimitMiddleware.withBodyLimit
                      )
      withTraces = tracing.fold(identity[ApiRoutes])(RequestTracingMiddleware.withTraces(_))
      never     <- ReadinessDrain
                 .serve(Duration.fromScala(serverConfig.shutdownDrainDuration), onListening)(
                   draining =>
                     withBodyLimit(HealthRoutes.routes(draining)) ++
                       SecurityHeadersMiddleware.withSecurityHeaders(
                         RequestIdMiddleware.withRequestId(
                           serverConfig.requestIdSource,
                           withTraces(
                             withBodyLimit(
                               // Around the limits, so that what they refuse is measured too
                               RequestMetricsMiddleware.withMetrics(
                                 largeResponseMiddleware.withResponseBufferLimit(
                                   ServerLimitsMiddleware.withLimits(
                                     protectedRoutes,
                                     concurrencyLimitMiddleware,
                                     concurrencyExemptRoutes = metadataRoutes.routes
                                   )
                                 )
                               )
                             )
                           )
                         )
                       )
                 )
                 .provideLayer {
                   val config =
                     ZLayer.succeed(
                       httpServerConfig(serverConfig, definition.largeBodies, protectedRoutes)
                     )
                   serverConfig.nettyThreads match {
                     case None    => config >>> Server.live
                     case Some(n) =>
                       (config ++ ZLayer.succeed(
                         NettyConfig.default.maxThreads(n)
                       )) >>> Server.customized
                   }
                 }
                 .mapError(StartupFailure("Server", _))
    } yield never

  private val httpClient: URLayer[Client, HttpClient] =
    ZLayer.fromFunction(HttpClient(_: Client, HttpCallTimeout, MaxResponseBytes))

  private val signingKeyClient: URLayer[
    HttpClient & SigningKeyConfig & AccessTokenConfig,
    SigningKeyClient
  ] =
    ZLayer.fromFunction(
      (client: HttpClient, config: SigningKeyConfig, accessTokenConfig: AccessTokenConfig) =>
        SigningKeyClient(client, config.uri, accessTokenConfig.algorithms)
    )

  private val introspectionClient: URLayer[
    HttpClient & IntrospectionConfig & ClientAssertionService,
    IntrospectionClient
  ] =
    ZLayer.fromFunction(
      (
          client: HttpClient,
          config: IntrospectionConfig,
          assertionService: ClientAssertionService
      ) => IntrospectionClient(client, config.uri, assertionService.create)
    )

  private def proofStoreLayer(
      proofStoreConfig: ProofStoreConfig,
      cleanupBatches: Int
  ): TaskLayer[UsedProofRepository & Option[PostgresDatabase]] =
    proofStoreConfig match {
      case ProofStoreConfig.Postgres(databaseConfig) =>
        ZLayer.scoped(PostgresDatabase.scoped(databaseConfig)) >>>
          (PostgresUsedProofRepository.withCleanupBudget(cleanupBatches) ++
            ZLayer.fromFunction((shared: PostgresDatabase) => Option(shared)))
      case ProofStoreConfig.Memory =>
        InMemoryUsedProofRepository.layer ++ ZLayer.succeed(Option.empty[PostgresDatabase])
    }

  /**
    * What was allowed on purpose, but is risky.
    */
  private def logWarnings(serverConfig: ServerConfig): UIO[Unit] =
    ZIO
      .logWarning("Settings that are not safe in production are allowed (ENVIRONMENT=development)")
      .when(serverConfig.environment == Environment.Development) *>
      (serverConfig.proofStore match {
        case ProofStoreConfig.Memory =>
          ZIO.logWarning(
            "Used proofs are kept in memory (PROOF_STORE=memory): for development only, because another server would accept them again"
          )
        case ProofStoreConfig.Postgres(databaseConfig) =>
          ZIO
            .logWarning("The connection to the database is not encrypted (DATABASE_TLS=disabled)")
            .when(databaseConfig.tls == DatabaseTls.Disabled)
            .unit
      })

  private val warnIfNativeCryptoUnavailable: UIO[Unit] =
    ZIO
      .logWarning("The native crypto library is not used, so signatures are checked slowly")
      .when(SignatureProvider.native.isEmpty)
      .unit

  private def httpServerConfig(
      serverConfig: ServerConfig,
      largeBodies: Option[LargeBodyPolicy],
      routes: ApiRoutes
  ): Server.Config = {
    // Netty can see no reads while a handler waits for an upstream response.
    val idle = routes.timeouts.valuesIterator.foldLeft(IdleTimeout) { (current, timeout) =>
      val minimum = timeout.plusSeconds(5)
      if (minimum.compareTo(current) > 0) minimum else current
    }
    Server.Config.default
      .binding(serverConfig.host, serverConfig.port)
      .requestStreaming(
        // zio-http refuses what is larger itself, unless some route takes it: then BodyLimitMiddleware does
        largeBodies.fold(Server.RequestStreaming.Disabled(BodyLimitMiddleware.DefaultLimit))(_ =>
          Server.RequestStreaming.Hybrid(BodyLimitMiddleware.DefaultLimit)
        )
      )
      .maxHeaderSize(NettyMaxHeaderBytes)
      .idleTimeout(idle)
      .gracefulShutdownTimeout(ShutdownConfig.InFlightRequestTimeout)
  }

}
