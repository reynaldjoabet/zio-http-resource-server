package resourceserver.testkit

import java.net.{InetAddress, InetSocketAddress}
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}
import java.security.KeyStore
import java.util.concurrent.{ConcurrentHashMap, Executors}

import zio.{Promise, RIO, Scope, Task, ZIO}
import zio.http.ClientSSLConfig

import com.sun.net.httpserver.{HttpsConfigurator, HttpsServer}
import javax.net.ssl.{KeyManagerFactory, SSLContext}

/**
  * An HTTPS server on this computer, with a certificate that no authority has signed.
  *
  * @param trust
  *   for a client that should trust the certificate
  */
final case class TestHttpsServer(port: Int, trust: ClientSSLConfig) {
  def url(path: String): String = s"https://localhost:$port$path"
}

object TestHttpsServer {

  /**
    * @param query
    *   without the question mark, and empty without a query
    * @param headers
    *   with their names in lower case, and only the first of several with one name
    */
  final case class Received(
      method: String,
      path: String,
      contentType: String,
      body: String,
      query: String = "",
      headers: Map[String, String] = Map.empty
  )

  final case class Answer(status: Int, body: String, headers: Map[String, String] = Map.empty)

  private val Password = "changeit"

  private final case class CachedCertificate(sslContext: SSLContext, certificatePem: String)

  // Generating an EC keypair spawns a `keytool` JVM. Share the self-signed certificate per host
  // name across tests so parallel suites do not contend on dozens of concurrent JVM startups.
  private val certificateCache =
    ConcurrentHashMap[String, Promise[Throwable, CachedCertificate]]()

  /**
    * Stops with the scope.
    *
    * @param name
    *   the host name in the certificate
    * @param answer
    *   None closes the connection without an answer
    */
  def start(name: String = "localhost", protocols: List[String] = Nil)(
      answer: Received => Option[Answer]
  ): RIO[Scope, TestHttpsServer] =
    for {
      certificate <- getOrCreateCertificate(name)
      directory   <- ZIO.acquireRelease(
                     ZIO.attemptBlocking(Files.createTempDirectory("test-https-server"))
                   )(delete(_).orDie)
      handlerExecutor <-
        ZIO.acquireRelease(ZIO.succeed(Executors.newVirtualThreadPerTaskExecutor()))(
          handlerExecutor =>
            ZIO.attemptBlocking {
              val _ = handlerExecutor.shutdownNow()
              if (!handlerExecutor.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS))
                throw IllegalStateException("HTTPS handlers did not terminate")
            }.orDie
        )
      server <- ZIO.acquireRelease(ZIO.attemptBlocking(HttpsServer.create()))(server =>
                  ZIO.succeedBlocking(server.stop(0))
                )
      _ <- ZIO.attemptBlocking {
             server.setExecutor(handlerExecutor)
             server.setHttpsConfigurator(
               if (protocols.isEmpty) HttpsConfigurator(certificate.sslContext)
               else
                 new HttpsConfigurator(certificate.sslContext) {
                   override def configure(
                       params: com.sun.net.httpserver.HttpsParameters
                   ): Unit = {
                     val sslParams = getSSLContext.getDefaultSSLParameters
                     sslParams.setProtocols(protocols.toArray)
                     params.setSSLParameters(sslParams)
                   }
                 }
             )
             val _ = server.createContext("/", exchange => handle(exchange, answer))
             server.bind(InetSocketAddress(InetAddress.getLoopbackAddress, 0), 0)
             server.start()
           }
      certificateFile = directory.resolve("certificate.pem")
      _              <- ZIO.attemptBlocking(Files.writeString(certificateFile, certificate.certificatePem))
    } yield TestHttpsServer(
      server.getAddress.getPort,
      ClientSSLConfig.FromCertFile(certificateFile.toString)
    )

  private def getOrCreateCertificate(name: String): Task[CachedCertificate] =
    ZIO.uninterruptibleMask { restore =>
      Promise.make[Throwable, CachedCertificate].flatMap { fresh =>
        Option(certificateCache.putIfAbsent(name, fresh)) match {
          case Some(existing) => restore(existing.await)
          case None           =>
            restore(createCertificate(name)).exit.flatMap { exit =>
              val cleanup =
                ZIO.succeed(certificateCache.remove(name, fresh)).unless(exit.isSuccess)
              cleanup *> fresh.done(exit) *> exit
            }
        }
      }
    }

  private def createCertificate(name: String): Task[CachedCertificate] =
    ZIO.scoped {
      for {
        directory <- ZIO.acquireRelease(
                       ZIO.attemptBlocking(Files.createTempDirectory("test-https-cert"))
                     )(delete(_).orDie)
        keyStore   <- createKeys(directory.resolve("keys.p12"), name)
        tlsContext <- ZIO.attemptBlocking(sslContext(keyStore))
        encoded     =
          java.util.Base64.getMimeEncoder
            .encodeToString(keyStore.getCertificate("server").getEncoded)
        pem = s"-----BEGIN CERTIFICATE-----\n$encoded\n-----END CERTIFICATE-----\n"
      } yield CachedCertificate(tlsContext, pem)
    }

  private def handle(
      exchange: com.sun.net.httpserver.HttpExchange,
      answer: Received => Option[Answer]
  ): Unit = {
    try {
      val request = Received(
        exchange.getRequestMethod,
        exchange.getRequestURI.getPath,
        Option(exchange.getRequestHeaders.getFirst("Content-Type")).getOrElse(""),
        String(exchange.getRequestBody.readAllBytes(), UTF_8),
        Option(exchange.getRequestURI.getRawQuery).getOrElse(""),
        headers(exchange)
      )
      answer(request).foreach { response =>
        response.headers.foreach((name, value) => exchange.getResponseHeaders.set(name, value))
        val responseBytes = response.body.getBytes(UTF_8)
        exchange.sendResponseHeaders(
          response.status,
          if (responseBytes.isEmpty) -1L else responseBytes.length.toLong
        )
        if (responseBytes.nonEmpty) exchange.getResponseBody.write(responseBytes)
      }
    } finally exchange.close()
  }

  private def headers(exchange: com.sun.net.httpserver.HttpExchange): Map[String, String] = {
    val requestHeaders = scala.collection.mutable.Map.empty[String, String]
    exchange.getRequestHeaders.forEach((name, values) =>
      requestHeaders.update(name.toLowerCase(java.util.Locale.ROOT), values.getFirst)
    )
    requestHeaders.toMap
  }

  private def delete(directory: Path): Task[Unit] = ZIO.attemptBlocking {
    directory.toFile.listFiles.foreach(file => Files.delete(file.toPath))
    Files.delete(directory)
  }

  /**
    * The JDK has no public API that makes a certificate, but it comes with `keytool`.
    */
  private def createKeys(file: Path, name: String): Task[KeyStore] = {
    val output = file.resolveSibling("keytool.log")
    val start  = ZIO.attemptBlocking {
      val keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString
      ProcessBuilder(
        List(keytool, "-genkeypair", "-alias", "server", "-keyalg", "EC", "-dname", s"CN=$name") ++
          List("-ext", s"san=dns:$name", "-validity", "1", "-storetype", "PKCS12") ++
          List("-keystore", file.toString, "-storepass", Password)*
      ).redirectErrorStream(true).redirectOutput(output.toFile).start()
    }
    // On interruption, stop keytool before the enclosing scope removes its directory.
    ZIO.acquireReleaseWith(start)(process =>
      ZIO.succeedBlocking {
        if (process.isAlive) {
          val _ = process.destroyForcibly().waitFor()
        }
      }
    ) { process =>
      ZIO.fromCompletionStage(process.onExit()).flatMap { finished =>
        ZIO.attemptBlocking {
          if (finished.exitValue() == 0) KeyStore.getInstance(file.toFile, Password.toCharArray)
          else throw IllegalStateException(s"keytool: ${Files.readString(output)}")
        }
      }
    }
  }

  private def sslContext(keys: KeyStore): SSLContext = {
    val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm)
    managers.init(keys, Password.toCharArray)
    val context = SSLContext.getInstance("TLS")
    context.init(managers.getKeyManagers, null, null)
    context
  }

}
