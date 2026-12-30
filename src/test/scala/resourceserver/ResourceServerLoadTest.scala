package resourceserver

import java.io.{BufferedInputStream, InputStream}
import java.net.{InetAddress, Socket}
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.TimeUnit.SECONDS

import scala.util.Using

import zio.*

import resourceserver.model.{ConcurrentRequestLimit, Port, PositiveDuration}
import resourceserver.testkit.TestResourceServer

/**
  * How many requests per second the whole server answers, with PostgreSQL and the default settings.
  * Every request has a proof of its own. Not a test: start it by hand, on a computer that does
  * nothing else.
  *
  * `sbt --client "Test/runMain resourceserver.ResourceServerLoadTest"`
  *
  * The client and the database share the processor with the server, and the database does not wait
  * for the disk (`fsync=off`). So compare the numbers of one computer with each other, and do not
  * plan a deployment with them.
  */
object ResourceServerLoadTest extends ZIOAppDefault {

  private type Measurement = (status: Int, elapsedNanos: Long)

  private val Connections = List(8, 64)
  private val Tokens      = 100
  private val Proofs      = 80_000
  private val RoundTime   = 8.seconds

  def run: ZIO[Any, Any, Any] = ZIO.scoped {
    for {
      testResourceServer <- TestResourceServer.start(
                              requestLimit = ConcurrentRequestLimit(200),
                              cacheTime = PositiveDuration(10, SECONDS)
                            )
      _ <- round(testResourceServer, 64).debug("warm-up")
      _ <- ZIO.foreachDiscard(Connections ++ Connections)(connections =>
             round(testResourceServer, connections).debug(s"$connections connections")
           )
    } yield ()
  }

  private def round(testResourceServer: TestResourceServer, connections: Int): Task[String] =
    for {
      tokens   <- ZIO.replicateZIO(Tokens)(testResourceServer.newToken()).map(_.toVector)
      nonce    <- testResourceServer.nonce(tokens.head)
      requests <- ZIO
                    .foreachPar(Vector.range(0, Proofs)) { n =>
                      val token = tokens(n % Tokens)
                      testResourceServer.newProof(token, Some(nonce)).map(request(token, _))
                    }
                    .withParallelism(8)
      next     = AtomicInteger()
      started <- Clock.nanoTime
      end      = started + RoundTime.toNanos
      sent    <- ZIO
                .foreachPar(Vector.range(0, connections))(_ =>
                  ZIO.attemptBlocking(send(testResourceServer.port, requests, next, end))
                )
                .map(_.flatten)
      finished <- Clock.nanoTime
    } yield summary(sent, (finished - started) / 1e9)

  private def request(token: String, proof: String): Array[Byte] =
    s"GET /me HTTP/1.1\r\nHost: localhost\r\nAuthorization: DPoP $token\r\nDPoP: $proof\r\n\r\n"
      .getBytes("US-ASCII")

  /**
    * On one connection, one request after the other: the status and the nanoseconds of each.
    */
  private def send(
      port: Port,
      requests: Vector[Array[Byte]],
      next: AtomicInteger,
      end: Long
  ): Vector[Measurement] =
    Using.resource(Socket(InetAddress.getLoopbackAddress, port)) { socket =>
      socket.setTcpNoDelay(true)
      socket.setSoTimeout(20_000)
      val in           = BufferedInputStream(socket.getInputStream)
      val measurements = Vector.newBuilder[Measurement]
      var index        = next.getAndIncrement()
      while (index < requests.length && java.lang.System.nanoTime < end) {
        val begun = java.lang.System.nanoTime
        socket.getOutputStream.write(requests(index))
        measurements += ((
          status = readStatus(in),
          elapsedNanos = java.lang.System.nanoTime - begun
        ))
        index = next.getAndIncrement()
      }
      measurements.result()
    }

  /**
    * Reads one answer to its end.
    */
  private def readStatus(in: InputStream): Int = {
    val status  = readLine(in).split(' ')(1).toInt
    val headers = Iterator.continually(readLine(in)).takeWhile(_.nonEmpty).toList
    val length  = headers.collectFirst { case s"content-length: $value" => value.toInt }
    in.skipNBytes(length.getOrElse(0).toLong)
    status
  }

  private def readLine(in: InputStream): String = {
    val line = StringBuilder()
    var char = in.read()
    while (char != '\n' && char >= 0) {
      if (char != '\r') line.append(char.toChar)
      char = in.read()
    }
    if (char < 0) throw java.io.EOFException("Connection closed during HTTP response headers")
    line.result().toLowerCase(java.util.Locale.ROOT)
  }

  private def summary(sent: Vector[Measurement], seconds: Double): String = {
    val times            = sent.map(_.elapsedNanos).sorted
    def at(part: Double) =
      f"${times((times.length * part).toInt.min(times.length - 1)) / 1e6}%.1f ms"
    val statuses = sent.groupMapReduce(_.status)(_ => 1)(_ + _)
    f"${sent.length / seconds}%.0f requests/s, median ${at(0.5)}, slowest 1%% over ${at(0.99)}, statuses ${statuses.mkString(", ")}"
  }

}
