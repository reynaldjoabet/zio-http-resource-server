package bench

import java.io.FileInputStream
import java.nio.file.{Files, Path}
import java.security.cert.CertificateFactory
import java.security.KeyStore

import scala.util.Using

import zio.*
import zio.http.ClientSSLConfig

import com.nimbusds.jose.jwk.{Curve, JWKSet}
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import resourceserver.testkit.TestAuthorizationServer

/**
  * The authorization server of `bench/loadtest/run.sh`, in a process of its own, so that its work is
  * not measured as work of the resource server.
  *
  * Writes to the folder in its argument: `signing-key.json` for [[MintLoadProofs]], `trust.p12` with
  * its certificate, and last `server.env` with the settings for the resource server.
  */
object LoadTestAuthorizationServer extends ZIOAppDefault {

  def run: ZIO[ZIOAppArgs & Scope, Any, Any] =
    for {
      arguments           <- getArgs
      folder               = Path.of(arguments.head)
      signingKey           = ECKeyGenerator(Curve.P_256).keyID("server").generate
      clientKey            = ECKeyGenerator(Curve.P_256).keyID("api").generate
      authorizationServer <- TestAuthorizationServer.start(JWKSet(signingKey), clientKey)
      _                   <- ZIO.attemptBlocking {
             authorizationServer.trust match {
               case ClientSSLConfig.FromCertFile(certificate) =>
                 writeTrust(Path.of(certificate), folder.resolve("trust.p12"))
               case other => sys.error(s"Expected the file of a certificate, found $other")
             }
             write(folder.resolve("signing-key.json"), signingKey.toJSONString)
             val settings = folder.resolve("server.env.unfinished")
             write(
               settings,
               s"""JWKS_URI='${authorizationServer.jwksUri}'
                  |INTROSPECTION_URI='${authorizationServer.introspectionUri}'
                  |CLIENT_PRIVATE_KEY='${clientKey.toJSONString}'
                  |""".stripMargin
             )
             // In one step, because the script waits for it
             Files.move(settings, folder.resolve("server.env"))
           }
      _ <- ZIO.never
    } yield ()

  private def writeTrust(certificate: Path, file: Path): Unit = {
    val store = KeyStore.getInstance("PKCS12")
    store.load(null, null)
    Using.resource(FileInputStream(certificate.toFile))(in =>
      store.setCertificateEntry(
        "server",
        CertificateFactory.getInstance("X.509").generateCertificate(in)
      )
    )
    Using.resource(Files.newOutputStream(file))(store.store(_, "changeit".toCharArray))
  }

  private def write(file: Path, text: String): Unit = { val _ = Files.writeString(file, text) }

}
