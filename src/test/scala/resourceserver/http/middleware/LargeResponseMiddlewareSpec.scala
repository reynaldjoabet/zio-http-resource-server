package resourceserver.http.middleware

import java.net.{InetSocketAddress, Socket}
import java.nio.charset.StandardCharsets.US_ASCII

import zio.*
import zio.http.{handler, Body, Method, Response, Routes, Server, Status}
import zio.test.*

import resourceserver.http.ApiRoutes
import resourceserver.model.{ByteLimit, Port}
import resourceserver.testkit.TestHttpClient

/**
  * With a real server and real connections, because what counts is when the network has taken an
  * answer.
  */
object LargeResponseMiddlewareSpec extends ZIOSpecDefault {

  // Far more than the buffers of the two sockets hold
  private val Large = 20_000_000
  private val text  = "0123456789" * (Large / 10)

  /**
    * A server that keeps one large answer at most. It closes a connection from which it reads
    * nothing for this long.
    */
  private def server(idle: Duration): RIO[Scope, Port] =
    for {
      middleware <- LargeResponseMiddleware.make(ByteLimit(30_000_000))
      routes      = middleware
                 .withResponseBufferLimit(
                   ApiRoutes.public(
                     Routes(
                       Method.GET / "large"  -> handler(Response.text(text)),
                       Method.GET / "failed" -> handler(
                         ZIO.fail(Response(Status.Conflict, body = Body.fromString(text)))
                       ),
                       Method.GET / "small" -> handler(Response.text("small"))
                     )
                   )
                 )
                 .routes
      running <-
        (ZLayer.succeed(Server.Config.default.port(0).idleTimeout(idle)) >>> Server.live).build
      port <- running.get[Server].install(routes) *> running.get[Server].port.map(Port.assume(_))
    } yield port

  /**
    * A client that asks and reads only the first line of the answer.
    */
  private def stalled(port: Port, path: String): RIO[Scope, (socket: Socket, status: Int)] =
    ZIO
      .acquireRelease(ZIO.attemptBlocking(Socket()))(socket => ZIO.succeedBlocking(socket.close()))
      .flatMap(socket =>
        ZIO.attemptBlocking {
          socket.setReceiveBufferSize(4096)
          socket.setSoTimeout(5000)
          socket.connect(InetSocketAddress("127.0.0.1", port), 5000)
          send(socket, s"GET $path HTTP/1.1\r\nHost: localhost\r\n\r\n")
          val in         = Option(socket.getInputStream).get
          val statusLine = Iterator
            .continually(in.read())
            .takeWhile { byte =>
              if (byte < 0) throw java.io.EOFException("Connection closed during HTTP status line")
              byte != '\r'
            }
            .map(_.toChar)
            .mkString
          (socket = socket, status = statusLine.split(' ')(1).toInt)
        }
      )

  private def send(socket: Socket, text: String): Unit =
    Option(socket.getOutputStream).foreach(_.write(text.getBytes(US_ASCII)))

  private def get(port: Port, path: String) = TestHttpClient.send(port, path, Nil)

  // Release the server and sockets while the live clock is still installed for shutdown.
  private def withServer[A](idle: Duration)(run: Port => RIO[Scope, A]): Task[A] =
    ZIO.scoped(server(idle).flatMap(run))

  def spec = suite("LargeResponseMiddleware")(
    test("sends a large answer whole, one after the other") {
      withServer(30.seconds) { port =>
        for {
          replies <- ZIO.foreach(1 to 3)(_ => get(port, "/large"))
        } yield assertTrue(
          replies.forall(_.status == 200),
          replies.forall(_.headers.get("content-length").contains(Large.toString)),
          replies.forall(_.headers.get("content-type").exists(_.startsWith("text/plain")))
        ) && assertTrue(replies.forall(_.body == text))
      }
    },
    test("refuses a large answer while another client does not read its own, and small ones not") {
      withServer(30.seconds) { port =>
        for {
          hangUp       <- ZIO.scopeWith(_.fork)
          firstReply   <- hangUp.extend(stalled(port, "/large"))
          refusedReply <- get(port, "/large")
          failed       <- get(port, "/failed")
          small        <- get(port, "/small")
          _            <- hangUp.close(Exit.unit)
          // The server hears of it a moment later
          afterReply <-
            get(port, "/large").repeat(
              Schedule.recurWhile[TestHttpClient.Reply](_.status == 503).addDelay(_ => 10.millis)
            )
        } yield assertTrue(
          firstReply.status == 200,
          refusedReply.status == 503,
          refusedReply.headers.get("retry-after").contains("1"),
          failed.status == 503,
          small.status == 200,
          afterReply.status == 200,
          afterReply.body.length == Large
        )
      }
    },
    test("ends an answer that nobody reads, also when the client goes on sending") {
      withServer(1.second) { port =>
        for {
          stalledReply <- stalled(port, "/large")
          _            <- ZIO
                 .attemptBlocking(send(stalledReply.socket, "GET /small HTTP/1.1\r\nX: y"))
                 .ignore
                 .repeat(Schedule.spaced(100.millis))
                 .forkScoped
          refusedReply <- get(port, "/large")
          // A 200 proves capacity was released. The one-second timeout can cut short a full download.
          recoveredStatus <- ZIO
                               .scoped(stalled(port, "/large").map(_.status))
                               .delay(100.millis)
                               .repeatWhile(_ == 503)
        } yield assertTrue(
          stalledReply.status == 200,
          refusedReply.status == 503,
          recoveredStatus == 200
        )
      }
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging @@ TestAspect.timeout(60.seconds)

}
