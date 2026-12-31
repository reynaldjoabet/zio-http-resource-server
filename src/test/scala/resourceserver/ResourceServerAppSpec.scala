package resourceserver

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets.UTF_8

import zio.*
import zio.test.*

object ResourceServerAppSpec extends ZIOSpecDefault {

  def spec = test("shutdown drains a bounded JSON queue and escapes embedded newlines") {
    ZIO.succeedBlocking {
      val sink   = ByteArrayOutputStream()
      val writer = ResourceServerApp.AsyncJsonOut(sink, 1)
      try
        (1 to 1000).foreach(i =>
          writer.enqueue(ResourceServerApp.LogEntry(0L, "INFO", "test", s"$i\n", None, Map.empty))
        )
      finally writer.close()
      val lines = sink.toString(UTF_8).linesIterator.toList
      assertTrue(lines.size == 1000, lines.last.contains("1000\\n"))
    }
  }

}
