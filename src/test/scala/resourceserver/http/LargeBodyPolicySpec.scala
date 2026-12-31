package resourceserver.http

import zio.*
import zio.http.{handler, Method, Request, Response, Routes}
import zio.test.*

import resourceserver.model.{ByteLimit, Port, Scope as OAuthScope, ScopeToken}
import resourceserver.testkit.{TestHttpClient, TestResourceServer}

/**
  * A server on which one route takes files.
  */
object LargeBodyPolicySpec extends ZIOSpecDefault {

  private given CanEqual[Method, Method] = CanEqual.derived

  private val Limit = 1024 * 1024
  private val write = ScopeToken("files:write")

  private val routes = Routes(
    Method.POST / "files" -> handler((request: Request) =>
      request.body.asChunk.orDie.map(bytes => Response.text(bytes.size.toString))
    ),
    Method.POST / "notes" -> handler((request: Request) =>
      request.body.asChunk.orDie.map(bytes => Response.text(bytes.size.toString))
    )
  )

  private val start = TestResourceServer.start(api =
    _ =>
      ZIO.succeed(
        ApiDefinition(
          List(write),
          _.protect(OAuthScope(write))(routes),
          Some(
            LargeBodyPolicy(
              ByteLimit(1024 * 1024),
              request => request.method == Method.POST && request.path.encode == "/files"
            )
          )
        )
      )
  )

  private def upload(server: TestResourceServer, path: String, size: Int) =
    server.call("POST", path, "files:write", "a" * size)

  private def anonymous(port: Port, path: String, size: Int) =
    TestHttpClient.send(port, path, method = "POST", body = "a" * size)

  // The server rejects the declared length and closes before reading a byte. Sending the whole
  // body concurrently can make the JDK report a broken pipe before exposing the 413 response.
  private def oversized(port: Port, path: String, size: Int): Task[String] =
    ZIO.attemptBlocking {
      val socket = java.net.Socket("127.0.0.1", port)
      try {
        socket.setSoTimeout(5000)
        val headers =
          s"POST $path HTTP/1.1\r\nHost: localhost\r\nContent-Length: $size\r\nConnection: close\r\n\r\n"
        socket.getOutputStream.write(headers.getBytes(java.nio.charset.StandardCharsets.US_ASCII))
        String(socket.getInputStream.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)
          .toLowerCase(java.util.Locale.ROOT)
      } finally socket.close()
    }

  def spec = suite("LargeBodyPolicy")(
    test("only the named route takes a large body, up to its limit") {
      for {
        server  <- start
        small   <- upload(server, "/files", 10)
        usual   <- upload(server, "/files", 64 * 1024)
        large   <- upload(server, "/files", 64 * 1024 + 1)
        largest <- upload(server, "/files", Limit)
        tooBig  <- oversized(server.port, "/files", Limit + 1)
        fits    <- upload(server, "/notes", 64 * 1024)
        other   <- oversized(server.port, "/notes", 64 * 1024 + 1)
        health  <- oversized(server.port, "/health/live", 64 * 1024 + 1)
      } yield assertTrue(
        List(small, usual, large, largest).map(_.body) ==
          List("10", "65536", "65537", Limit.toString),
        tooBig.startsWith("http/1.1 413 "),
        tooBig.contains("invalid_request"),
        tooBig.contains("\r\nx-request-id:"),
        tooBig.contains("\r\nx-content-type-options: nosniff"),
        tooBig.contains("\r\ncontent-security-policy:"),
        fits.body == "65536",
        other.startsWith("http/1.1 413 "),
        other.contains("\r\nx-request-id:"),
        health.startsWith("http/1.1 413 ")
      )
    },
    test("says no without a token before the body is there, many times on one connection") {
      for {
        server  <- start
        replies <- ZIO.foreach(1 to 20)(_ => anonymous(server.port, "/files", Limit))
        after   <- upload(server, "/files", Limit)
      } yield assertTrue(replies.forall(_.status == 401), after.status == 200)
    },
    test("ten uploads at once") {
      for {
        server  <- start
        replies <- ZIO.foreachPar(1 to 10)(_ => upload(server, "/files", Limit))
      } yield assertTrue(replies.forall(_.body == Limit.toString))
    },
    test("counts a body whose length is not told") {
      for {
        server <- start
        answer <-
          ZIO.attemptBlocking {
            val socket = java.net.Socket("127.0.0.1", server.port)
            try {
              socket.setSoTimeout(5000)
              val out = socket.getOutputStream
              out.write(
                "POST /files HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".getBytes
              )
              (1 to 70).foreach { _ =>
                out.write(("400\r\n" + "a" * 1024 + "\r\n").getBytes)
              }
              out.flush()
              String(socket.getInputStream.readNBytes(12))
            } finally socket.close()
          }
      } yield assertTrue(answer == "HTTP/1.1 413")
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging @@ TestAspect.timeout(60.seconds)

}
