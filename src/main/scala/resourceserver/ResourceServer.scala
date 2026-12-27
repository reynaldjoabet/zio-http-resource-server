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
import resourceserver.http.health.{HealthRoutes, ReadinessDrain}
import resourceserver.http.metadata.MetadataRoutes
import resourceserver.http.middleware.{
  AuthMiddleware,
  RequestLimitMiddleware,
  RouteLimitsMiddleware
}
import resourceserver.http.profile.ProfileRoutes
import resourceserver.infra.*
import resourceserver.model.*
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
  * Puts the parts together.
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
    * @param trustedCertificates
    *   the certificates to trust for the authorization server
    * @param onListening
    *   gets the port once requests are answered
    */
  def run(
      config: ServerConfig,
      trustedCertificates: ClientSSLConfig = ClientSSLConfig.FromSystemTrustStore,
      onListening: Port => UIO[Unit] = _ => ZIO.unit
  ): IO[StartupFailure, Nothing] =
    logWarnings(config) *> logSlowSignatures *> serve(config, onListening).provide(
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
      usedProofs(config.proofStore).mapError(StartupFailure("Database", _)),
      ClientAssertionService.layer,
      RevocationService.layer,
      DpopNonceService.layer,
      DpopProofVerifier.layer,
      AccessTokenVerifier.layer,
      RequestVerifier.layer
    )

  private def serve(
      config: ServerConfig,
      onListening: Port => UIO[Unit]
  ): ZIO[RequestVerifier, StartupFailure, Nothing] =
    for {
      requestVerifier        <- ZIO.service[RequestVerifier]
      requestLimitMiddleware <- RequestLimitMiddleware.make(config.requestLimit)
      metadataRoutes          = MetadataRoutes(
                         config.publicUrl,
                         config.accessToken.issuer,
                         List(ProfileRoutes.ReadScopeToken)
                       )
      profileRoutes =
        ProfileRoutes(
          AuthMiddleware(requestVerifier, config.publicUrl, metadataRoutes.metadataUrl)
        ).routes
      never <- ReadinessDrain
                 .serve(Duration.fromScala(config.drainTime), onListening)(draining =>
                   HealthRoutes.routes(draining) ++ RouteLimitsMiddleware.withLimits(
                     metadataRoutes.routes ++ profileRoutes,
                     requestLimitMiddleware
                   )
                 )
                 .provideLayer(ZLayer.succeed(settings(config)) >>> Server.live)
                 .mapError(StartupFailure("Server", _))
    } yield never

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

  private def usedProofs(config: ProofStoreConfig): TaskLayer[UsedProofRepository] =
    config match {
      case ProofStoreConfig.Postgres(database) =>
        ZLayer.scoped(CommonDatabase.scoped(database)) >>> PostgresUsedProofRepository.layer
      case ProofStoreConfig.Memory => InMemoryUsedProofRepository.layer
    }

  /**
    * What was allowed on purpose, but is risky.
    */
  private def logWarnings(config: ServerConfig): UIO[Unit] = config.proofStore match {
    case ProofStoreConfig.Memory =>
      ZIO.logWarning(
        "Used proofs are kept in memory (PROOF_STORE=memory): for development only, because another server would accept them again"
      )
    case ProofStoreConfig.Postgres(database) =>
      ZIO
        .logWarning("The connection to the database is not encrypted (DATABASE_TLS=disabled)")
        .when(database.tls == DatabaseTls.Disabled)
        .unit
  }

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
