package resourceserver.infra

import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.TimeUnit.SECONDS

import zio.*
import zio.http.{Body, Client, ClientSSLConfig, Header, Headers}
import zio.test.*

import resourceserver.infra.HttpClient.Failure
import resourceserver.model.{ByteLimit, HttpsUrl, NonNegativeDuration}
import resourceserver.testkit.TestHttpsServer
import resourceserver.testkit.TestHttpsServer.{Answer, Received}

object HttpClientSpec extends ZIOSpecDefault {

  private val DefaultTimeout = NonNegativeDuration(10, SECONDS)

  private def client(trust: ClientSSLConfig, timeout: NonNegativeDuration = DefaultTimeout) =
    HttpClient
      .verifying(trust)
      .build
      .map(clientEnvironment =>
        HttpClient(
          clientEnvironment.get[Client],
          timeout,
          ByteLimit(1000)
        )
      )

  /**
    * A client that trusts a server with this answer.
    */
  private def connected(
      answer: Received => Option[Answer],
      timeout: NonNegativeDuration = DefaultTimeout
  ) =
    for {
      testHttpsServer <- TestHttpsServer.start()(answer)
      httpClient      <- client(testHttpsServer.trust, timeout)
    } yield (httpClient, HttpsUrl.assume(testHttpsServer.url("/a")))

  private def isTransportError(requestResult: Either[Failure, Any]): Boolean = requestResult match {
    case Left(Failure.TransportError(_)) => true
    case _                               => false
  }

  def spec = suite("HttpClient")(
    test("sends a form") {
      for {
        (httpClient, url) <-
          connected(request =>
            Some(Answer(201, s"${request.method} ${request.contentType} ${request.body}"))
          )
        answer <- httpClient.postForm(url, "a=1&b=%26")
      } yield assertTrue(
        answer.status == 201,
        String(answer.body.toArray, "UTF-8") == "POST application/x-www-form-urlencoded a=1&b=%26"
      )
    },
    test("sends a PUT with its body, and a DELETE") {
      for {
        (httpClient, url) <-
          connected(request => Some(Answer(200, s"${request.method} ${request.body}")))
        put    <- httpClient.put(url, Body.fromString("text"))
        delete <- httpClient.delete(url)
      } yield assertTrue(
        String(put.body.toArray, "UTF-8") == "PUT text",
        String(delete.body.toArray, "UTF-8") == "DELETE "
      )
    },
    test("sends the headers and the query, and asks for JSON unless told otherwise") {
      for {
        (httpClient, url) <- connected(request =>
                               Some(
                                 Answer(
                                   200,
                                   List("x-api-key", "accept", "content-type")
                                     .flatMap(request.headers.get)
                                     .mkString(" ") + s" ${request.query} ${request.body}"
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
    test("refuses a server whose certificate is not trusted") {
      for {
        testHttpsServer <- TestHttpsServer.start()(_ => Some(Answer(200, "{}")))
        httpClient      <- client(ClientSSLConfig.FromSystemTrustStore)
        requestResult   <- httpClient.get(HttpsUrl.assume(testHttpsServer.url("/"))).either
      } yield assertTrue(isTransportError(requestResult))
    },
    test("refuses a trusted certificate for another host") {
      for {
        testHttpsServer <-
          TestHttpsServer.start(name = "other.example")(_ => Some(Answer(200, "{}")))
        httpClient    <- client(testHttpsServer.trust)
        requestResult <- httpClient.get(HttpsUrl.assume(testHttpsServer.url("/"))).either
      } yield assertTrue(isTransportError(requestResult))
    },
    test("reads an answer of the longest size, and refuses one byte more") {
      for {
        (httpClient, url) <-
          connected(request =>
            Some(Answer(200, "a" * (if (request.method == "GET") 1000 else 1001)))
          )
        fits    <- httpClient.get(url)
        tooLong <- httpClient.postForm(url, "").either
      } yield assertTrue(fits.body.size == 1000, tooLong == Left(Failure.TooLarge))
    },
    test("does not follow a redirect") {
      for {
        (httpClient, url) <-
          connected(request =>
            Some(Answer(if (request.path == "/a") 302 else 200, "", Map("Location" -> "/b")))
          )
        answer <- httpClient.get(url)
      } yield assertTrue(answer.status == 302)
    },
    test("sends all but a POST again when the connection was closed, but only twice") {
      val attemptCount = AtomicInteger()
      for {
        (httpClient, url) <- connected { _ =>
                               val _ = attemptCount.incrementAndGet()
                               None
                             }
        get         <- httpClient.get(url).either
        getAttempts  = attemptCount.getAndSet(0)
        post        <- httpClient.postForm(url, "").either
        postAttempts = attemptCount.getAndSet(0)
        put         <- httpClient.put(url, Body.fromString("a")).either
        delete      <- httpClient.delete(url).either
      } yield assertTrue(
        isTransportError(get),
        getAttempts == 3,
        isTransportError(post),
        postAttempts == 1,
        isTransportError(put),
        isTransportError(delete),
        // Twice the same is once
        attemptCount.get == 6
      )
    },
    test("gives up a slow server in time") {
      for {
        (httpClient, url) <- connected(
                               _ => {
                                 Thread.sleep(6000)
                                 None
                               },
                               timeout = NonNegativeDuration(2, SECONDS)
                             )
        (time, requestResult) <- httpClient.get(url).either.timed
      } yield assertTrue(requestResult == Left(Failure.TimedOut), time.toMillis < 5000L)
    },
    test("accepts TLS 1.3 and refuses a server that only offers an older version") {
      for {
        tls11Server <-
          TestHttpsServer.start(protocols = List("TLSv1.1"))(_ => Some(Answer(200, "{}")))
        tls11Client <- client(tls11Server.trust)
        tls11Result <- tls11Client.get(HttpsUrl.assume(tls11Server.url("/"))).either
        tls12Server <-
          TestHttpsServer.start(protocols = List("TLSv1.2"))(_ => Some(Answer(200, "{}")))
        tls12Client <- client(tls12Server.trust)
        tls12Result <- tls12Client.get(HttpsUrl.assume(tls12Server.url("/"))).either
        tls13Server <-
          TestHttpsServer.start(protocols = List("TLSv1.3"))(_ => Some(Answer(200, "{}")))
        tls13Client <- client(tls13Server.trust)
        tls13Result <- tls13Client.get(HttpsUrl.assume(tls13Server.url("/")))
      } yield assertTrue(
        isTransportError(tls11Result),
        isTransportError(tls12Result),
        tls13Result.status == 200
      )
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging

}
