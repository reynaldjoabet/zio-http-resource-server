package resourceserver

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets.UTF_8

import zio.*
import zio.test.*

object ResourceServerAppSpec extends ZIOSpecDefault {

  def spec = suite("JSON logging")(
    test("a stalled sink leaves queue space for priority events") {
      ZIO.succeedBlocking {
        val started = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val sink    = new ByteArrayOutputStream() {
          override def write(bytes: Array[Byte], offset: Int, size: Int): Unit = {
            started.countDown()
            val _ = release.await(5, java.util.concurrent.TimeUnit.SECONDS)
            super.write(bytes, offset, size)
          }
        }
        val writer = ResourceServerApp.AsyncJsonLogWriter(sink, 16)
        val entry  = ResourceServerApp.LogEntry(0L, "INFO", "test", "event", None, Map.empty)
        try {
          writer.enqueue(entry)
          require(started.await(3, java.util.concurrent.TimeUnit.SECONDS))
          (1 to 100).foreach(_ => writer.enqueue(entry))
          writer.enqueue(entry.copy(level = LogLevel.Error.label, message = "priority"))
        } finally {
          release.countDown()
          writer.close()
        }
        val lines = sink.toString(UTF_8).linesIterator.toList
        assertTrue(lines.sizeIs == 17, lines.last.contains("priority"))
      }
    },
    test("a failed output stream is reported even when PrintStream suppresses the exception") {
      ZIO.tagged("test", "failed writer") {
        for {
          writer <- ZIO.succeedBlocking {
                      val sink = new java.io.OutputStream {
                        override def write(value: Int): Unit =
                          throw new java.io.IOException(s"write failed: $value")
                      }
                      val logger =
                        ResourceServerApp.AsyncJsonLogWriter(new java.io.PrintStream(sink), 2)
                      logger.enqueue(
                        ResourceServerApp.LogEntry(0L, "ERROR", "test", "event", None, Map.empty)
                      )
                      logger.close()
                      logger
                    }
          _        <- writer.publishMetrics
          failures <- zio.metrics.Metric.counter("log_writer_failures_total").value
        } yield assertTrue(failures.count == 1.0)
      }
    },
    test("shutdown drains a bounded JSON queue and escapes embedded newlines") {
      ZIO.succeedBlocking {
        val sink   = ByteArrayOutputStream()
        val writer = ResourceServerApp.AsyncJsonLogWriter(sink, 1100)
        try
          (1 to 1000).foreach(i =>
            writer.enqueue(ResourceServerApp.LogEntry(0L, "INFO", "test", s"$i\n", None, Map.empty))
          )
        finally writer.close()
        val lines = sink.toString(UTF_8).linesIterator.toList
        assertTrue(lines.sizeIs == 1000, lines.last.contains("1000\\n"))
      }
    }
  )

}
