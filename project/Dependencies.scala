import sbt._

object Dependencies {

  private object Version {

    val hikari         = "7.1.0"
    val iron           = "3.4.1"
    val jsoniter       = "2.45.0"
    val munit          = "1.3.7"
    val nimbus         = "10.11.1"
    val postgresql     = "42.7.15"
    val testcontainers = "2.0.5"
    val zio            = "2.1.28"
    val zioCache       = "0.4.1"
    val zioHttp        = "3.12.1"
    val zioLogging     = "2.5.5"

  }

  // Types that check their value
  lazy val iron = "io.github.iltotore" %% "iron" % Version.iron

  // The JSON of the documents. iron-jsoniter checks refined types when they are read. The macros write the codecs while
  // compiling, so they are not needed at run time.
  lazy val ironJsoniter = "io.github.iltotore" %% "iron-jsoniter" % Version.iron

  lazy val jsoniterCore =
    "com.github.plokhotnyuk.jsoniter-scala" %% "jsoniter-scala-core" % Version.jsoniter

  lazy val jsoniterMacros =
    "com.github.plokhotnyuk.jsoniter-scala" %% "jsoniter-scala-macros" % Version.jsoniter

  lazy val zio = "dev.zio" %% "zio" % Version.zio

  // The server, and the client for the calls to the authorization server
  lazy val zioHttp = "dev.zio" %% "zio-http" % Version.zioHttp

  // Keeps the answers about tokens for a few seconds
  lazy val zioCache = "dev.zio" %% "zio-cache" % Version.zioCache

  // Logs as JSON, those of Netty and Hikari (SLF4J) included
  lazy val zioLogging            = "dev.zio" %% "zio-logging"               % Version.zioLogging
  lazy val zioLoggingSlf4jBridge = "dev.zio" %% "zio-logging-slf4j2-bridge" % Version.zioLogging

  // The used proofs, shared by all servers
  lazy val postgresql = "org.postgresql" % "postgresql" % Version.postgresql
  lazy val hikari     = "com.zaxxer"     % "HikariCP"   % Version.hikari

  // Reads signed JWTs and keys, and checks PS256 and ES256 signatures. Security relevant: keep it up to date
  lazy val nimbusJoseJwt = "com.nimbusds" % "nimbus-jose-jwt" % Version.nimbus

  // For what runs in ZIO; the types in `model` are tested with munit
  lazy val zioTest    = "dev.zio" %% "zio-test"     % Version.zio
  lazy val zioTestSbt = "dev.zio" %% "zio-test-sbt" % Version.zio

  // PostgreSQL in Docker
  lazy val testcontainersPostgresql =
    "org.testcontainers" % "testcontainers-postgresql" % Version.testcontainers

  lazy val munit = "org.scalameta" %% "munit" % Version.munit

}
