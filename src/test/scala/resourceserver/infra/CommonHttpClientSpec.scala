package resourceserver.infra

import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.TimeUnit.SECONDS

import zio.*
import zio.http.{Client, ClientSSLConfig}
import zio.test.*

import resourceserver.infra.CommonHttpClient.Failure
import resourceserver.model.{ByteLimit, HttpsUrl, PositiveDuration}
import resourceserver.testkit.TestHttpsServer
import resourceserver.testkit.TestHttpsServer.{Answer, Received}

object CommonHttpClientSpec extends ZIOSpecDefault {

  private def client(trust: ClientSSLConfig) =
    CommonHttpClient
      .verifying(trust)
      .build
      .map(all => CommonHttpClient(all.get[Client], PositiveDuration(2, SECONDS), ByteLimit(1000)))

  /**
    * A client that trusts a server with this answer.
    */
  private def connected(answer: Received => Option[Answer]) =
    for {
      server <- TestHttpsServer.start()(answer)
      client <- client(server.trust)
    } yield (client, HttpsUrl.assume(server.url("/a")))

  private def isNoAnswer(found: Either[Failure, Any]): Boolean = found match {
    case Left(Failure.NoAnswer(_)) => true
    case _                         => false
  }

  def spec = suite("CommonHttpClient")(
    test("sends a form") {
      for {
        (client, url) <-
          connected(got => Some(Answer(201, s"${got.method} ${got.contentType} ${got.body}")))
        answer <- client.postForm(url, "a=1&b=%26")
      } yield assertTrue(
        answer.status == 201,
        String(answer.body.toArray, "UTF-8") == "POST application/x-www-form-urlencoded a=1&b=%26"
      )
    },
    test("refuses a server whose certificate is not trusted") {
      for {
        server <- TestHttpsServer.start()(_ => Some(Answer(200, "{}")))
        client <- client(ClientSSLConfig.FromSystemTrustStore)
        found  <- client.get(HttpsUrl.assume(server.url("/"))).either
      } yield assertTrue(isNoAnswer(found))
    },
    test("refuses a trusted certificate for another host") {
      for {
        server <- TestHttpsServer.start(name = "other.example")(_ => Some(Answer(200, "{}")))
        client <- client(server.trust)
        found  <- client.get(HttpsUrl.assume(server.url("/"))).either
      } yield assertTrue(isNoAnswer(found))
    },
    test("reads an answer of the longest size, and refuses one byte more") {
      for {
        (client, url) <-
          connected(got => Some(Answer(200, "a" * (if (got.method == "GET") 1000 else 1001))))
        fits    <- client.get(url)
        tooLong <- client.postForm(url, "").either
      } yield assertTrue(fits.body.size == 1000, tooLong == Left(Failure.TooLarge))
    },
    test("does not follow a redirect") {
      for {
        (client, url) <-
          connected(got =>
            Some(Answer(if (got.path == "/a") 302 else 200, "", Map("Location" -> "/b")))
          )
        answer <- client.get(url)
      } yield assertTrue(answer.status == 302)
    },
    test("sends a GET again when the connection was closed, but only twice, and never a POST") {
      val count = AtomicInteger()
      for {
        (client, url) <- connected { _ =>
                           val _ = count.incrementAndGet()
                           None
                         }
        get  <- client.get(url).either
        gets  = count.getAndSet(0)
        post <- client.postForm(url, "").either
        posts = count.get
      } yield assertTrue(isNoAnswer(get), gets == 3, isNoAnswer(post), posts == 1)
    },
    test("gives up a slow server in time") {
      for {
        (client, url) <- connected { _ =>
                           Thread.sleep(6000)
                           None
                         }
        (time, found) <- client.get(url).either.timed
      } yield assertTrue(found == Left(Failure.TimedOut), time.toMillis < 3500L)
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging

}
