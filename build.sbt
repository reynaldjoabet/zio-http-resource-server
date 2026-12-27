import com.typesafe.sbt.packager.docker.Cmd
import Dependencies._

ThisBuild / scalaVersion     := "3.9.0"
ThisBuild / version          := "0.1.0-SNAPSHOT"
ThisBuild / organization     := "com.example"
ThisBuild / organizationName := "example"

ThisBuild / scalacOptions := Seq(
  "-encoding",
  "UTF-8",
  "-no-indent",
  "-deprecation",
  "-feature",
  "-unchecked",
  "-Werror",
  "-Wunused:all",
  "-Wvalue-discard",
  "-Wnonunit-statement",
  "-language:strictEquality",
  "-Xcheck-macros",
  "-Wsafe-init",
  "-Yexplicit-nulls"
)

// `Docker/publishLocal` builds the image `zio-http-resource-server`, which runs as a user without rights
lazy val imageSettings = Seq(
  // By tag and digest. Dependabot does not read build.sbt: look for a new digest with every release
  // (`docker buildx imagetools inspect eclipse-temurin:25-jre-noble`). Not Alpine, where the native crypto cannot run
  dockerBaseImage :=
    "eclipse-temurin:25-jre-noble@sha256:e1f573688f5faf6da5726c0edc3a52bfd8b160f512532ba3aa5a37a79d5c9ffb",
  // The API and the metrics
  dockerExposedPorts := Seq(8080, 9464),
  // The base image is only made again every few weeks, so add the security updates that Ubuntu has since then
  dockerCommands := {
    val commands = dockerCommands.value
    val root     = commands.lastIndexWhere(_ == Cmd("USER", "root"))
    commands.patch(
      root + 1,
      Seq(
        Cmd(
          "RUN",
          "apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*"
        )
      ),
      0
    )
  },
  Universal / javaOptions ++= Seq(
    // Of the memory limit of the container. The rest is for threads, Netty's buffers and the native library
    "-J-XX:MaxRAMPercentage=60",
    // To be started again, and not go on half working
    "-J-XX:+ExitOnOutOfMemoryError",
    "-J--enable-native-access=ALL-UNNAMED",
    "-J--sun-misc-unsafe-memory-access=allow"
  ),
  // For deploy/migrations, so that the image always has the migrations that its version needs
  Universal / mappings ++= {
    val converter = fileConverter.value
    val folder    = (Compile / resourceDirectory).value / "db" / "migration"
    (folder ** "*.sql")
      .get()
      .map(file => converter.toVirtualFile(file.toPath) -> s"migrations/${file.getName}")
  }
)

lazy val root = (project in file("."))
  .enablePlugins(JavaAppPackaging, DockerPlugin)
  .settings(
    imageSettings,
    name                 := "zio-http-resource-server",
    libraryDependencies ++= Seq(
      iron,
      ironZioJson,
      munit % Test,
      zio,
      zioHttp,
      zioJson,
      zioCache,
      zioLogging,
      zioLoggingSlf4jBridge,
      zioMetricsPrometheus,
      nimbusJoseJwt,
      magnumZio,
      postgresql,
      hikari,
      zioTest                  % Test,
      zioTestSbt               % Test,
      testcontainersPostgresql % Test
    ) ++ nativeCrypto,
    Compile / mainClass := Some("resourceserver.Main"),
    // A JVM of their own, so that Testcontainers removes its container when the tests end
    Test / fork := true,
    // The native crypto library. Without this, Java warns about it, and a later version will refuse it
    Test / javaOptions += "--enable-native-access=ALL-UNNAMED"
  )

// See https://www.scala-sbt.org/1.x/docs/Using-Sonatype.html for instructions on how to publish to Sonatype.
