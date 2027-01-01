package resourceserver.testkit

import java.time.Instant
import java.util.concurrent.TimeUnit.SECONDS
import java.util.UUID

import zio.*

import com.nimbusds.jose.jwk.{Curve, JWKSet}
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import resourceserver.config.dpop.{DpopNonceConfig, DpopProofConfig, ProofStoreConfig}
import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.config.keys.*
import resourceserver.config.metrics.MetricsConfig
import resourceserver.config.token.*
import resourceserver.config.tracing.TracingConfig
import resourceserver.config.ServerConfig
import resourceserver.http.profile.ProfileRoutes
import resourceserver.http.ApiDefinition
import resourceserver.infra.PostgresDatabase
import resourceserver.model.{
  BindHost,
  ByteLimit,
  ClientId,
  ConcurrentRequestLimit,
  Environment,
  Issuer,
  NonNegativeDuration,
  Port,
  PublicUrl
}
import resourceserver.model.introspection.ClientSigningKey
import resourceserver.model.jose.{AudienceMember, SignatureAlgorithms}
import resourceserver.testkit.TestCredentials.*
import resourceserver.testkit.TestHttpClient.Reply
import resourceserver.ResourceServer

/**
  * The whole server, running, and a client of it with a token and a key, that changes what it sends
  * when a test says so.
  */
final class TestResourceServer private (
    val port: Port,
    val metricsPort: Port,
    val authorizationServer: TestAuthorizationServer
) {

  def newToken(
      claims: Map[String, String] => Map[String, String] = identity,
      header: Map[String, String] => Map[String, String] = identity,
      sign: Sign = withES256(serverKey)
  ): UIO[String] = Clock.instant.map(now =>
    token(
      header = header,
      claims = defaultClaims =>
        claims(
          defaultClaims ++ Map(
            "iat"   -> now.getEpochSecond.toString,
            "exp"   -> (now.getEpochSecond + 300).toString,
            "jti"   -> s"\"${UUID.randomUUID}\"",
            "scope" -> "\"profile:read\""
          )
        ),
      sign = sign
    )
  )

  def newProof(
      token: String,
      nonce: Option[String],
      claims: Map[String, String] => Map[String, String] = identity,
      header: Map[String, String] => Map[String, String] = identity,
      sign: Sign = withES256(clientKey)
  ): UIO[String] = Clock.instant.map(now =>
    proof(
      token,
      header = header,
      claims = defaultClaims =>
        claims(
          (defaultClaims - "nonce") ++ Map(
            "htu" -> "\"https://api.example/v1/me\"",
            "iat" -> now.getEpochSecond.toString,
            "jti" -> s"\"${UUID.randomUUID}\""
          ) ++ nonce.map(value => "nonce" -> s"\"$value\"")
        ),
      sign = sign
    )
  )

  def get(token: String, proofs: String*): Task[Reply] =
    TestHttpClient.send(
      port,
      "/me",
      ("Authorization" -> s"DPoP $token") :: proofs.toList.map("DPoP" -> _)
    )

  /**
    * Any request, from any user, as a well-behaved client sends it: a token with this scope, a
    * nonce from the server and a proof for this method and address.
    *
    * @param path
    *   may have a query, which is not part of the proof
    * @param headers
    *   extra headers sent alongside `Authorization` and `DPoP`
    * @param authTime
    *   optional `auth_time` claim for routes requiring recent login (RFC 9470)
    * @param acr
    *   optional `acr` claim for routes requiring a specific authentication context
    * @param extraClaims
    *   optional additional JWT claims (raw JSON values)
    */
  def call(
      method: String,
      path: String,
      scope: String,
      body: String = "",
      user: String = "user-1",
      headers: List[(String, String)] = Nil,
      authTime: Option[Instant] = None,
      acr: Option[String] = None,
      extraClaims: Map[String, String] = Map.empty
  ): Task[Reply] = {
    def proof(token: String, nonce: Option[String]) = newProof(
      token,
      nonce,
      _ ++ Map(
        "htm" -> s"\"$method\"",
        "htu" -> s"\"https://api.example/v1${path.takeWhile(_ != '?')}\""
      )
    )
    def send(token: String, proof: String) = TestHttpClient.send(
      port,
      path,
      ("Authorization" -> s"DPoP $token") :: ("DPoP" -> proof) :: headers,
      method,
      body
    )
    val loginClaims =
      authTime.map(time => "auth_time" -> time.getEpochSecond.toString).toMap ++
        acr.map(value => "acr" -> s"\"$value\"").toMap
    for {
      token <-
        newToken(
          _ ++ Map("scope" -> s"\"$scope\"", "sub" -> s"\"$user\"") ++ loginClaims ++ extraClaims
        )
      firstReply <- proof(token, None).flatMap(send(token, _))
      reply      <-
        firstReply.headers
          .get("dpop-nonce")
          .fold(ZIO.succeed(firstReply))(nonce => proof(token, Some(nonce)).flatMap(send(token, _)))
    } yield reply
  }

  /**
    * As a client does it: once without a nonce, to get one.
    */
  def nonce(token: String): Task[String] =
    newProof(token, None).flatMap(get(token, _)).map(_.headers.getOrElse("dpop-nonce", ""))

  def getWithNonce(
      token: String,
      claims: Map[String, String] => Map[String, String] = identity
  ): Task[Reply] =
    nonce(token).flatMap(value => newProof(token, Some(value), claims)).flatMap(get(token, _))

}

object TestResourceServer {

  private val apiKey = ECKeyGenerator(Curve.P_256).generate

  def start(
      nonceConfig: DpopNonceConfig = DpopNonceConfig(nonceKey()),
      testDatabase: Option[TestDatabase] = None,
      maxConcurrentRequests: ConcurrentRequestLimit = ConcurrentRequestLimit(50),
      cacheTtl: NonNegativeDuration = NonNegativeDuration(0, SECONDS),
      api: Option[PostgresDatabase] => ZIO[Scope, Throwable, ApiDefinition] = _ =>
        ZIO.succeed(ProfileRoutes.api),
      inMemoryProofStore: Boolean = false,
      tracing: Option[TracingConfig] = None,
      tokenAlgorithms: SignatureAlgorithms = SignatureAlgorithms.Fapi2,
      dpopAlgorithms: SignatureAlgorithms = SignatureAlgorithms.Fapi2
  ): RIO[Scope, TestResourceServer] =
    for {
      authorization <- TestAuthorizationServer.start(
                         JWKSet(java.util.List.of(serverKey, serverRSAKey)),
                         apiKey
                       )
      (proofStore, environment) <-
        if (inMemoryProofStore)
          ZIO.succeed((ProofStoreConfig.Memory, Environment.Development))
        else
          testDatabase
            .fold(TestDatabase.scoped())(ZIO.succeed(_))
            .map(db => (ProofStoreConfig.Postgres(db.config), Environment.Production))
      serverConfig = ServerConfig(
                       BindHost("127.0.0.1"),
                       // The system chooses one. One chosen here could be taken before the server has it
                       Port(0),
                       PublicUrl("https://api.example/v1"),
                       maxConcurrentRequests,
                       ByteLimit(64 * 1024 * 1024),
                       NonNegativeDuration(0, SECONDS),
                       MetricsConfig(BindHost("127.0.0.1"), Port(0)),
                       AccessTokenConfig(
                         Issuer("https://as.example"),
                         AudienceMember("https://api.example"),
                         algorithms = tokenAlgorithms
                       ),
                       SigningKeyConfig(authorization.jwksUri),
                       IntrospectionConfig(
                         authorization.introspectionUri,
                         ClientId("api"),
                         valueOf(ClientSigningKey.either(apiKey.toJSONString)),
                         cacheTtl = cacheTtl
                       ),
                       nonceConfig,
                       proofStore,
                       environment,
                       tracing = tracing,
                       dpopProof = DpopProofConfig(algorithms = dpopAlgorithms)
                     )
      apiPortReady     <- Promise.make[Nothing, Port]
      metricsPortReady <- Promise.make[Nothing, Port]
      serverFiber      <- ResourceServer
                       .run(
                         serverConfig,
                         api,
                         authorization.trust,
                         apiPortReady.succeed(_).unit,
                         metricsPortReady.succeed(_).unit
                       )
                       .mapError(failure => RuntimeException(failure.toString))
                       .forkScoped
      port <- apiPortReady.await.raceFirst(serverFiber.join)
      // The metrics are there first
      metricsPort <- metricsPortReady.await
    } yield new TestResourceServer(port, metricsPort, authorization)

}
