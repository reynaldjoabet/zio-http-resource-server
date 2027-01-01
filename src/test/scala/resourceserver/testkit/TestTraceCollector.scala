package resourceserver.testkit

import java.net.{InetAddress, InetSocketAddress}
import java.nio.charset.StandardCharsets.ISO_8859_1
import java.util.concurrent.ConcurrentLinkedQueue

import scala.jdk.CollectionConverters.*

import zio.*

import com.sun.net.httpserver.HttpServer
import resourceserver.model.tracing.TracesUrl

/**
  * Takes traces as an OpenTelemetry collector does, and keeps what was sent.
  */
final class TestTraceCollector private (
    val url: TracesUrl,
    bodies: ConcurrentLinkedQueue[String]
) {

  /**
    * The bytes as text: names and attributes can be read in it.
    */
  def received: UIO[String] = ZIO.succeed(bodies.asScala.mkString("\n"))

}

object TestTraceCollector {

  val start: RIO[Scope, TestTraceCollector] =
    for {
      bodies <- ZIO.succeed(ConcurrentLinkedQueue[String]())
      server <- ZIO.acquireRelease(ZIO.attemptBlocking {
                  val server =
                    HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress, 0), 0)
                  val _ = server.createContext(
                    "/v1/traces",
                    exchange => {
                      val _ = bodies.add(String(exchange.getRequestBody.readAllBytes, ISO_8859_1))
                      exchange.sendResponseHeaders(200, -1)
                      exchange.close()
                    }
                  )
                  server.start()
                  server
                })(server => ZIO.succeedBlocking(server.stop(0)))
      url <- ZIO
               .fromEither(
                 TracesUrl.either(s"http://127.0.0.1:${server.getAddress.getPort}/v1/traces")
               )
               .mapError(IllegalStateException(_))
    } yield TestTraceCollector(url, bodies)

}
