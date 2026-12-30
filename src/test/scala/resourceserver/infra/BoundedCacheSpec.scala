package resourceserver.infra

import zio.*
import zio.test.*

object BoundedCacheSpec extends ZIOSpecDefault {

  def spec = suite("BoundedCache")(
    test("a late failure cannot remove a replacement after expiry") {
      for {
        clock <- ZIO.clock
        cache <- BoundedCache.make[String, String](10, 1.minute, Some(clock))
        _     <- ZIO.succeed(cache.put("token", "first"))
        _     <- TestClock.adjust(40.seconds)
        hit   <- ZIO.succeed(cache.get("token"))
        _     <- TestClock.adjust(21.seconds)
      } yield {
        val previous = cache.putIfAbsent("token", "second")
        val removed  = cache.removeIfEqual("token", "first")
        assertTrue(
          hit.contains("first"),
          previous.isEmpty,
          !removed,
          cache.get("token").contains("second")
        )
      }
    }
  )

}
