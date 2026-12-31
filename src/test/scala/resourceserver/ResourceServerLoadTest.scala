package resourceserver

import java.io.{BufferedInputStream, InputStream}
import java.net.{InetAddress, Socket}
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.TimeUnit.SECONDS

import scala.util.Using

import zio.*

import resourceserver.model.{ConcurrentRequestLimit, NonNegativeDuration, Port}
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
                              maxConcurrentRequests = ConcurrentRequestLimit(200),
                              cacheTtl = NonNegativeDuration(10, SECONDS)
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
                    .foreachPar(Vector.range(0, Proofs)) { requestIndex =>
                      val token = tokens(requestIndex % Tokens)
                      testResourceServer.newProof(token, Some(nonce)).map(request(token, _))
                    }
                    .withParallelism(8)
      nextRequestIndex = AtomicInteger()
      roundStartNanos <- Clock.nanoTime
      deadlineNanos    = roundStartNanos + RoundTime.toNanos
      measurements    <- ZIO
                        .foreachPar(Vector.range(0, connections))(_ =>
                          ZIO.attemptBlocking(
                            send(testResourceServer.port, requests, nextRequestIndex, deadlineNanos)
                          )
                        )
                        .map(_.flatten)
      roundEndNanos <- Clock.nanoTime
    } yield summary(measurements, (roundEndNanos - roundStartNanos) / 1e9)

  private def request(token: String, proof: String): Array[Byte] =
    s"GET /me HTTP/1.1\r\nHost: localhost\r\nAuthorization: DPoP $token\r\nDPoP: $proof\r\n\r\n"
      .getBytes("US-ASCII")

  /**
    * On one connection, one request after the other: the status and the nanoseconds of each.
    */
  private def send(
      port: Port,
      requests: Vector[Array[Byte]],
      nextRequestIndex: AtomicInteger,
      deadlineNanos: Long
  ): Vector[Measurement] =
    Using.resource(Socket(InetAddress.getLoopbackAddress, port)) { socket =>
      socket.setTcpNoDelay(true)
      socket.setSoTimeout(20_000)
      val in           = BufferedInputStream(socket.getInputStream)
      val measurements = Vector.newBuilder[Measurement]
      var requestIndex = nextRequestIndex.getAndIncrement()
      while (requestIndex < requests.length && java.lang.System.nanoTime < deadlineNanos) {
        val requestStartNanos = java.lang.System.nanoTime
        socket.getOutputStream.write(requests(requestIndex))
        measurements += ((
          status = readStatus(in),
          elapsedNanos = java.lang.System.nanoTime - requestStartNanos
        ))
        requestIndex = nextRequestIndex.getAndIncrement()
      }
      measurements.result()
    }

  /**
    * Reads one answer to its end.
    */
  private def readStatus(in: InputStream): Int = {
    val status             = readLine(in).split(' ')(1).toInt
    val headers            = Iterator.continually(readLine(in)).takeWhile(_.nonEmpty).toList
    val contentLengthBytes = headers.collectFirst { case s"content-length: $value" => value.toInt }
    in.skipNBytes(contentLengthBytes.getOrElse(0).toLong)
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

  private def summary(measurements: Vector[Measurement], elapsedSeconds: Double): String = {
    val sortedLatenciesNanos        = measurements.map(_.elapsedNanos).sorted
    def latencyAt(quantile: Double) = {
      val index =
        (sortedLatenciesNanos.length * quantile).toInt.min(sortedLatenciesNanos.length - 1)
      f"${sortedLatenciesNanos(index) / 1e6}%.1f ms"
    }
    val statusCounts = measurements.groupMapReduce(_.status)(_ => 1)(_ + _)
    require(
      measurements.nonEmpty && statusCounts.keySet == Set(200),
      s"Invalid authenticated run, statuses: $statusCounts"
    )
    f"${measurements.length / elapsedSeconds}%.0f HTTP 200/s, median ${latencyAt(0.5)}, p95 ${latencyAt(0.95)}, slowest 1%% over ${latencyAt(0.99)}, statuses ${statusCounts.mkString(", ")}"
  }

}
