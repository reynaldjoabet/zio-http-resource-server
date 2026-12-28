package resourceserver.infra

import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.TimeUnit.SECONDS

import zio.*
import zio.http.{Body, Client, ClientSSLConfig, Header, Headers}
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
      testHttpsServer <- TestHttpsServer.start()(answer)
      httpClient      <- client(testHttpsServer.trust)
    } yield (httpClient, HttpsUrl.assume(testHttpsServer.url("/a")))

  private def isNoAnswer(found: Either[Failure, Any]): Boolean = found match {
    case Left(Failure.NoAnswer(_)) => true
    case _                         => false
  }

  def spec = suite("CommonHttpClient")(
    test("sends a form") {
      for {
        (httpClient, url) <-
          connected(got => Some(Answer(201, s"${got.method} ${got.contentType} ${got.body}")))
        answer <- httpClient.postForm(url, "a=1&b=%26")
      } yield assertTrue(
        answer.status == 201,
        String(answer.body.toArray, "UTF-8") == "POST application/x-www-form-urlencoded a=1&b=%26"
      )
    },
    test("sends a PUT with its body, and a DELETE") {
      for {
        (httpClient, url) <- connected(got => Some(Answer(200, s"${got.method} ${got.body}")))
        put               <- httpClient.put(url, Body.fromString("text"))
        delete            <- httpClient.delete(url)
      } yield assertTrue(
        String(put.body.toArray, "UTF-8") == "PUT text",
        String(delete.body.toArray, "UTF-8") == "DELETE "
      )
    },
    test("sends the headers and the query, and asks for JSON unless told otherwise") {
      for {
        (httpClient, url) <- connected(got =>
                               Some(
                                 Answer(
                                   200,
                                   List("x-api-key", "accept", "content-type")
                                     .flatMap(got.headers.get)
                                     .mkString(" ") + s" ${got.query} ${got.body}"
                                 )
                               )
                             )
        query = HttpsUrl.assume(s"$url?q=1")
        get  <- httpClient.get(query, Headers("X-Api-Key" -> "secret"))
        post <- httpClient.post(
                  query,
                  Body.fromString("text"),
                  Headers(
                    Header.Accept(zio.http.MediaType.text.plain),
                    Header.ContentType(zio.http.MediaType.text.plain)
                  )
                )
      } yield assertTrue(
        String(get.body.toArray, "UTF-8").startsWith("secret application/json"),
        String(get.body.toArray, "UTF-8").endsWith(" q=1 "),
        String(post.body.toArray, "UTF-8") == "text/plain text/plain q=1 text"
      )
    },
    test("reads how long to wait after too many requests, only when it is in seconds") {
      def wait(text: String) =
        connected(_ => Some(Answer(429, "", Map("Retry-After" -> text)))).flatMap(
          (httpClient, url) => httpClient.get(url).map(_.retryAfter)
        )
      for {
        seconds  <- wait("30")
        date     <- wait("Fri, 31 Dec 2027 23:59:59 GMT")
        negative <- wait("-1")
      } yield assertTrue(seconds.contains(30.seconds), date.isEmpty, negative.isEmpty)
    },
    test("does not connect to an address inside our network when somebody else chose it") {
      val count = AtomicInteger()
      for {
        testHttpsServer <- TestHttpsServer.start() { _ =>
                             val _ = count.incrementAndGet()
                             Some(Answer(200, "{}"))
                           }
        clients <- ZIO.foreach(
                     List(OutgoingAddresses.PublicOnly, OutgoingAddresses.PrivateNetworksAllowed)
                   )(rule => CommonHttpClient.verifying(testHttpsServer.trust, rule).build)
        found <-
          ZIO.foreach(
            clients.flatMap(client =>
              List("localhost", "127.0.0.1").map(host =>
                CommonHttpClient(client.get[Client], PositiveDuration(2, SECONDS), ByteLimit(1000))
                  .get(HttpsUrl.assume(s"https://$host:${testHttpsServer.port}/a"))
              )
            )
          )(_.either)
      } yield assertTrue(found.size == 4, found.forall(isNoAnswer), count.get == 0)
    },
    test("refuses a server whose certificate is not trusted") {
      for {
        testHttpsServer <- TestHttpsServer.start()(_ => Some(Answer(200, "{}")))
        httpClient      <- client(ClientSSLConfig.FromSystemTrustStore)
        found           <- httpClient.get(HttpsUrl.assume(testHttpsServer.url("/"))).either
      } yield assertTrue(isNoAnswer(found))
    },
    test("refuses a trusted certificate for another host") {
      for {
        testHttpsServer <-
          TestHttpsServer.start(name = "other.example")(_ => Some(Answer(200, "{}")))
        httpClient <- client(testHttpsServer.trust)
        found      <- httpClient.get(HttpsUrl.assume(testHttpsServer.url("/"))).either
      } yield assertTrue(isNoAnswer(found))
    },
    test("reads an answer of the longest size, and refuses one byte more") {
      for {
        (httpClient, url) <-
          connected(got => Some(Answer(200, "a" * (if (got.method == "GET") 1000 else 1001))))
        fits    <- httpClient.get(url)
        tooLong <- httpClient.postForm(url, "").either
      } yield assertTrue(fits.body.size == 1000, tooLong == Left(Failure.TooLarge))
    },
    test("does not follow a redirect") {
      for {
        (httpClient, url) <-
          connected(got =>
            Some(Answer(if (got.path == "/a") 302 else 200, "", Map("Location" -> "/b")))
          )
        answer <- httpClient.get(url)
      } yield assertTrue(answer.status == 302)
    },
    test("sends all but a POST again when the connection was closed, but only twice") {
      val count = AtomicInteger()
      for {
        (httpClient, url) <- connected { _ =>
                               val _ = count.incrementAndGet()
                               None
                             }
        get    <- httpClient.get(url).either
        gets    = count.getAndSet(0)
        post   <- httpClient.postForm(url, "").either
        posts   = count.getAndSet(0)
        put    <- httpClient.put(url, Body.fromString("a")).either
        delete <- httpClient.delete(url).either
      } yield assertTrue(
        isNoAnswer(get),
        gets == 3,
        isNoAnswer(post),
        posts == 1,
        isNoAnswer(put),
        isNoAnswer(delete),
        // Twice the same is once
        count.get == 6
      )
    },
    test("gives up a slow server in time") {
      for {
        (httpClient, url) <- connected { _ =>
                               Thread.sleep(6000)
                               None
                             }
        (time, found) <- httpClient.get(url).either.timed
      } yield assertTrue(found == Left(Failure.TimedOut), time.toMillis < 3500L)
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging

}
