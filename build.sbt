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
      ironJsoniter,
      jsoniterCore,
      jsoniterMacros % "compile-internal,test-internal",
      munit          % Test,
      zio,
      zioHttp,
      zioCache,
      zioLogging,
      zioLoggingSlf4jBridge,
      nimbusJoseJwt,
      postgresql,
      hikari,
      zioTest                  % Test,
      zioTestSbt               % Test,
      testcontainersPostgresql % Test
    ),
    Compile / mainClass := Some("resourceserver.Main"),
    // A JVM of their own, so that Testcontainers removes its container when the tests end
    Test / fork := true
  )

// See https://www.scala-sbt.org/1.x/docs/Using-Sonatype.html for instructions on how to publish to Sonatype.
