package resourceserver.testkit

import java.net.URLDecoder
import java.nio.charset.StandardCharsets.UTF_8
import java.util.concurrent.atomic.{AtomicInteger, AtomicReference}

import zio.{RIO, Scope, ZIO}
import zio.http.ClientSSLConfig

import resourceserver.model.jose.SignedJwt
import com.nimbusds.jose.jwk.{JWK, JWKSet}
import resourceserver.model.*
import resourceserver.model.introspection.*
import resourceserver.testkit.TestHttpsServer.{Answer, Received}

/**
  * An authorization server that gives its keys at `/jwks` and answers at `/introspect`, but only to
  * a client that signs its assertion with the right key.
  */
final class TestAuthorizationServer private (
    server: TestHttpsServer,
    revoked: AtomicReference[Set[String]],
    down: AtomicReference[Boolean],
    hanging: AtomicReference[Boolean],
    hangingLock: AnyRef,
    hangingCount: AtomicInteger,
    asked: AtomicInteger
) {

  def jwksUri: HttpsUrl              = HttpsUrl.assume(server.url("/jwks"))
  def introspectionUri: HttpsUrl     = HttpsUrl.assume(server.url("/introspect"))
  def trust: ClientSSLConfig         = server.trust
  def revoke(token: String): Unit    = { val _ = revoked.updateAndGet(_ + token) }
  def setDown(isDown: Boolean): Unit = down.set(isDown)

  def setHanging(isHanging: Boolean): Unit = hangingLock.synchronized {
    hanging.set(isHanging)
    if (!isHanging) hangingLock.notifyAll()
  }

  /**
    * How many requests are currently suspended inside the simulated hang.
    */
  def waitingWhileHanging: Int = hangingCount.get

  /**
    * How often it was asked about a token.
    */
  def introspections: Int = asked.get

}

object TestAuthorizationServer {

  private def parameters(form: String): Map[String, String] =
    form
      .split('&')
      .toList
      .map { entry =>
        val (name, value) = entry.span(_ != '=')
        URLDecoder.decode(name, UTF_8) -> URLDecoder.decode(value.drop(1), UTF_8)
      }
      .toMap

  def start(keys: JWKSet, clientKey: JWK): RIO[Scope, TestAuthorizationServer] =
    ZIO.suspendSucceed {
      val revoked      = AtomicReference(Set.empty[String])
      val down         = AtomicReference(false)
      val hanging      = AtomicReference(false)
      val hangingLock  = new AnyRef
      val hangingCount = AtomicInteger()
      val asked        = AtomicInteger()

      def introspect(form: String): Answer = {
        val formFields         = parameters(form)
        val authenticatedReply = for {
          token         <- formFields.get("token")
          assertionType <- formFields.get("client_assertion_type")
          assertion     <- formFields.get("client_assertion")
          if assertionType == (ClientAssertionType.JwtBearer: String)
          signedAssertion <- SignedJwt.read(assertion)
          if signedAssertion.isVerifiedBy(clientKey.toPublicJWK)
          clientAssertionClaims <- signedAssertion.claims[ClientAssertionClaims].toOption
          if clientAssertionClaims.iss == "api" && clientAssertionClaims.exp.isAfter(
            java.time.Instant.now
          )
        } yield Answer(200, s"""{"active":${!revoked.get.contains(token)}}""")
        authenticatedReply.getOrElse(Answer(401, """{"error":"invalid_client"}"""))
      }

      def answer(received: Received): Answer = (received.method, received.path) match {
        case ("GET", "/jwks")        => Answer(200, keys.toString(true))
        case ("POST", "/introspect") =>
          val _ = asked.incrementAndGet()
          introspect(received.body)
        case _ => Answer(404, "")
      }

      TestHttpsServer
        .start() { request =>
          if (hanging.get) {
            val _ = hangingCount.incrementAndGet()
            try {
              val deadline = System.nanoTime() + 10_000_000_000L
              hangingLock.synchronized {
                while (hanging.get) {
                  val remainingMillis = (deadline - System.nanoTime()) / 1_000_000L
                  if (remainingMillis <= 0L) hanging.set(false)
                  else hangingLock.wait(remainingMillis)
                }
              }
            } catch { case _: InterruptedException => () }
            finally { val _ = hangingCount.decrementAndGet() }
            None
          } else Some(if (down.get) Answer(503, "") else answer(request))
        }
        .map(
          new TestAuthorizationServer(_, revoked, down, hanging, hangingLock, hangingCount, asked)
        )
    }

}
