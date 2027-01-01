import sbt._

object Dependencies {

  private object Version {

    val accp           = "2.6.0"
    val caffeine       = "3.3.1"
    val hikari         = "7.1.0"
    val iron           = "3.4.1"
    val magnum         = "2.0.0"
    val munit          = "1.3.7"
    val nimbus         = "10.11.1"
    val opentelemetry  = "1.69.1"
    val postgresql     = "42.7.15"
    val slf4j          = "2.0.20"
    val testcontainers = "2.0.5"
    val zio            = "2.2.0"
    val zioHttp        = "3.12.1"
    val zioJson        = "1.1.3"
    val zioLogging     = "2.5.5"
    val zioMetrics     = "2.6.1"

  }

  // Types that check their value
  lazy val iron = "io.github.iltotore" %% "iron" % Version.iron

  // The JSON of the documents. iron-zio-json checks refined types when they are read. zio-json is a newer version than
  // the one iron-zio-json asks for.
  lazy val zioJson     = "dev.zio"            %% "zio-json"      % Version.zioJson
  lazy val ironZioJson = "io.github.iltotore" %% "iron-zio-json" % Version.iron

  lazy val zio = "dev.zio" %% "zio" % Version.zio

  // The server, and the client for the calls to the authorization server
  lazy val zioHttp = "dev.zio" %% "zio-http" % Version.zioHttp

  // Remembers the access tokens that were checked, and for a few seconds what the authorization server said about them
  lazy val caffeine = "com.github.ben-manes.caffeine" % "caffeine" % Version.caffeine

  // Logs as JSON, those of Netty and Hikari (SLF4J) included
  lazy val zioLogging            = "dev.zio" %% "zio-logging"               % Version.zioLogging
  lazy val zioLoggingSlf4jBridge = "dev.zio" %% "zio-logging-slf4j2-bridge" % Version.zioLogging

  // The metrics of ZIO in the text format of Prometheus
  lazy val zioMetricsPrometheus =
    "dev.zio" %% "zio-metrics-connectors-prometheus" % Version.zioMetrics

  // Traces, sent as OTLP over HTTP with Java's own HTTP client, and not with OkHttp, which brings Kotlin
  lazy val opentelemetrySdk = "io.opentelemetry" % "opentelemetry-sdk" % Version.opentelemetry

  lazy val opentelemetryOtlp =
    ("io.opentelemetry" % "opentelemetry-exporter-otlp" % Version.opentelemetry)
      .exclude("io.opentelemetry" % "opentelemetry-exporter-sender-okhttp")

  lazy val opentelemetrySender =
    "io.opentelemetry" % "opentelemetry-exporter-sender-jdk" % Version.opentelemetry

  // The OpenTelemetry SDK logs with java.util.logging. This sends it to our logs
  lazy val julToSlf4j = "org.slf4j" % "jul-to-slf4j" % Version.slf4j

  // The used proofs, shared by all servers
  lazy val postgresql = "org.postgresql" % "postgresql" % Version.postgresql
  lazy val hikari     = "com.zaxxer"     % "HikariCP"   % Version.hikari

  // Runs the SQL, as ZIO effects
  lazy val magnumZio = "com.augustnagro" %% "magnumzio" % Version.magnum

  // Reads signed JWTs and keys, and checks PS256 and ES256 signatures. Security relevant: keep it up to date
  lazy val nimbusJoseJwt = "com.nimbusds" % "nimbus-jose-jwt" % Version.nimbus

  // Checks ES256 and PS256 signatures in native code. Security relevant: keep it up to date. A jar holds the library
  // of one platform. This is the one of this computer, for `run` and the tests
  lazy val nativeCrypto = nativeCryptoFor(
    (sys.props("os.name"), sys.props("os.arch")) match {
      case (os, "aarch64") if os.startsWith("Mac") => "osx-aarch_64"
      case (_, "aarch64")                          => "linux-aarch_64"
      case _                                       => "linux-x86_64"
    }
  )

  // The Docker image has another one for each processor, by Docker's name for it
  lazy val nativeCryptoOfImage = Map(
    "amd64" -> nativeCryptoFor("linux-x86_64"),
    "arm64" -> nativeCryptoFor("linux-aarch_64")
  )

  private def nativeCryptoFor(platform: String) =
    ("software.amazon.cryptools" % "AmazonCorrettoCryptoProvider" % Version.accp).classifier(
      platform
    )

  // For what runs in ZIO; the types in `model` are tested with munit
  lazy val zioTest    = "dev.zio" %% "zio-test"     % Version.zio
  lazy val zioTestSbt = "dev.zio" %% "zio-test-sbt" % Version.zio

  // Keeps the spans in memory
  lazy val opentelemetryTesting =
    "io.opentelemetry" % "opentelemetry-sdk-testing" % Version.opentelemetry

  // PostgreSQL in Docker
  lazy val testcontainersPostgresql =
    "org.testcontainers" % "testcontainers-postgresql" % Version.testcontainers

  lazy val munit = "org.scalameta" %% "munit" % Version.munit

}
