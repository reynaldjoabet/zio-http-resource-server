import com.typesafe.sbt.packager.docker.CmdLike
import Dependencies._

ThisBuild / scalaVersion     := "3.9.0"
ThisBuild / version          := sys.env.getOrElse("RELEASE_VERSION", "0.1.0")
ThisBuild / organization     := "moneystack"
ThisBuild / organizationName := "MoneyStack"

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

// The native crypto of the image. Not on the classpath of the server here, because the jars of two processors cannot be
// on one classpath
lazy val ImageCrypto = config("image-crypto").hide

// The image is described in `Dockerfile`. `Docker/publishLocal` builds it for the processor of this computer, and
// `Docker/publish` builds it for both and sends it to the registry
lazy val imageSettings = Seq(
  ivyConfigurations     += ImageCrypto,
  libraryDependencies  ++= nativeCryptoOfImage.values.map(_ % ImageCrypto).toSeq,
  dockerRepository      := sys.env.get("DOCKER_REGISTRY").orElse(Some("localhost")),
  dockerBuildxPlatforms := nativeCryptoOfImage.keys.map(processor => s"linux/$processor").toSeq,
  dockerBuildOptions   ++= Seq(
    s"--build-arg=VERSION=${version.value}",
    // The stage with the security updates, which Docker would otherwise keep from the first time
    "--no-cache-filter=system"
  ),
  dockerCommands := {
    val dockerfile = IO.read(baseDirectory.value / "Dockerfile")
    Seq(new CmdLike { def makeContent: String = dockerfile })
  },
  // Only to tell the plugin what the Dockerfile exposes: it warns about an image without ports
  dockerExposedPorts := Seq(8080, 9464),
  // The Dockerfile makes the layers, so the plugin does not have to sort the files
  Docker / dockerGroupLayers := PartialFunction.empty,
  // The files for the `COPY`s of the Dockerfile
  Docker / mappings := {
    val converter = fileConverter.value
    val ownJar    = (Compile / packageBin).value
    val crypto    = nativeCryptoOfImage.toSeq.map { case (processor, module) =>
      val classifier = module.explicitArtifacts.flatMap(_.classifier).mkString
      val jars       = update.value
        .select(configurationFilter(ImageCrypto.name))
        .filter(_.getName.endsWith(s"-$classifier.jar"))
      jars match {
        case Seq(jar) => converter.toVirtualFile(jar.toPath) -> s"crypto/$processor/${jar.getName}"
        case _        => sys.error(s"Expected one jar of the native crypto for $processor, found $jars")
      }
    }
    val jars = (Universal / mappings).value.collect {
      case (jar, path) if jar == ownJar                                                => jar -> s"app/${path.stripPrefix("lib/")}"
      case (jar, path) if path.startsWith("lib/") && !path.contains(nativeCrypto.name) =>
        jar -> s"libs/${path.stripPrefix("lib/")}"
    }
    val migrations = ((Compile / resourceDirectory).value / "db" / "migration" ** "*.sql")
      .get()
      .map(file => converter.toVirtualFile(file.toPath) -> s"migrations/${file.getName}")
    jars ++ crypto ++ migrations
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
      caffeine,
      zioLogging,
      zioLoggingSlf4jBridge,
      zioMetricsPrometheus,
      opentelemetrySdk,
      opentelemetryOtlp,
      opentelemetrySender,
      julToSlf4j,
      nimbusJoseJwt,
      magnumZio,
      postgresql,
      hikari,
      // Optional in the published POM so downstream apps do not inherit the build machine's classifier
      nativeCrypto             % Optional,
      zioTest                  % Test,
      zioTestSbt               % Test,
      opentelemetryTesting     % Test,
      testcontainersPostgresql % Test
    ),
    Compile / mainClass := Some("resourceserver.Main"),
    // An application has its own copy. Flyway would find both, and could take our afterMigrate.sql, with fewer rights
    Compile / packageBin / mappings ~= (_.filterNot { case (_, path) => path.startsWith("db/") }),
    // Publish the test kit as well: applications start the whole server in their tests with it
    Test / publishArtifact := true,
    // A JVM of their own, so that Testcontainers removes its container when the tests end
    Test / fork := true,
    // The native crypto library. Without this, Java warns about it, and a later version will refuse it
    Test / javaOptions += "--enable-native-access=ALL-UNNAMED",
    // As in the Dockerfile, so that HttpClientSpec tests that our client follows it
    Test / javaOptions += "-Djdk.tls.client.protocols=TLSv1.3"
  )

// Measures single steps of a request with JMH (`sbt --client "bench/Jmh/run"`) and the whole server with
// `bench/loadtest/run.sh`. Not part of the library
lazy val bench = (project in file("bench"))
  // The test kit makes the tokens and proofs
  .dependsOn(root % "compile->test")
  .enablePlugins(JmhPlugin, JavaAppPackaging)
  .settings(
    name           := "zio-http-resource-server-bench",
    publish / skip := true,
    // nativeCrypto is Optional on root, so bench adds it explicitly for JMH and load-test runs
    libraryDependencies += nativeCrypto,
    // The native crypto library, as in the server
    Jmh / javaOptions += "--enable-native-access=ALL-UNNAMED"
  )

// See https://www.scala-sbt.org/1.x/docs/Using-Sonatype.html for instructions on how to publish to Sonatype.
