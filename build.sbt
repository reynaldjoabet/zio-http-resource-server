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

lazy val root = (project in file("."))
  .settings(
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
      nativeCrypto,
      magnumZio,
      postgresql,
      hikari,
      zioTest                  % Test,
      zioTestSbt               % Test,
      testcontainersPostgresql % Test
    ),
    Compile / mainClass := Some("resourceserver.Main"),
    // A JVM of their own, so that Testcontainers removes its container when the tests end
    Test / fork := true,
    // The native crypto library. Without this, Java warns about it, and a later version will refuse it
    Test / javaOptions += "--enable-native-access=ALL-UNNAMED"
  )

// See https://www.scala-sbt.org/1.x/docs/Using-Sonatype.html for instructions on how to publish to Sonatype.
