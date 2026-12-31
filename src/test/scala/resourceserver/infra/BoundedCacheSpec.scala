package resourceserver.infra

import zio.*
import zio.test.*

object BoundedCacheSpec extends ZIOSpecDefault {

  def spec = suite("BoundedCache")(
    test("reads do not extend the lifetime of an entry") {
      for {
        cache <- BoundedCache.makeWithZioClock[String, String](10, 1.minute)
        _     <- ZIO.succeed(cache.put("token", "first"))
        _     <- TestClock.adjust(59.seconds)
        hit   <- ZIO.succeed(cache.get("token"))
        _     <- TestClock.adjust(1.second)
      } yield assertTrue(hit.contains("first"), cache.get("token").isEmpty)
    },
    test("a replacement gets its own full lifetime") {
      for {
        cache <- BoundedCache.makeWithZioClock[String, String](10, 1.minute)
        _     <- ZIO.succeed(cache.put("token", "first"))
        _     <- TestClock.adjust(30.seconds)
        _     <- ZIO.succeed(cache.put("token", "second"))
        _     <- TestClock.adjust(59.seconds)
        hit   <- ZIO.succeed(cache.get("token"))
        _     <- TestClock.adjust(1.second)
      } yield assertTrue(hit.contains("second"), cache.get("token").isEmpty)
    },
    test("zero lifetime disables reuse") {
      BoundedCache.make[String, String](10, Duration.Zero).map { cache =>
        cache.put("token", "first")
        assertTrue(cache.get("token").isEmpty)
      }
    },
    test("concurrent insertions agree on a single winner") {
      for {
        cache   <- BoundedCache.make[String, String](10, 1.minute)
        results <- ZIO.foreachPar((1 to 64).toList) { i =>
                     ZIO.succeed {
                       val value = i.toString
                       value -> cache.putIfAbsent("token", value)
                     }
                   }
      } yield {
        val winners = results.collect { case (value, None) => value }
        val stored  = cache.get("token")
        assertTrue(
          winners.size == 1,
          winners == stored.toList,
          results.forall(_._2.forall(stored.contains))
        )
      }
    },
    test("maintenance brings the number of entries back within capacity") {
      for {
        cache <- BoundedCache.make[String, String](1, 1.minute)
        _     <- ZIO.succeed {
               cache.put("a", "first")
               cache.put("b", "second")
             }
        settled <- Live.live(
                     ZIO
                       .succeed(List("a", "b").count(key => cache.get(key).isDefined))
                       .repeat(Schedule.recurUntil[Int](_ == 1) && Schedule.spaced(10.millis))
                       .map(_._1)
                       .timeout(5.seconds)
                   )
      } yield assertTrue(settled.contains(1))
    },
    test("weighted capacity charges larger payloads more than one slot") {
      val cache = BoundedCache.weighted[String, String](2, 1.minute)((_, value) => value.length)
      cache.put("a", "a" * 3000)
      cache.put("b", "b" * 3000)
      Live
        .live(
          ZIO
            .succeed(List("a", "b").count(key => cache.get(key).isDefined))
            .repeat(Schedule.recurUntil[Int](_ == 1) && Schedule.spaced(10.millis))
            .map(_._1)
            .timeout(5.seconds)
        )
        .map(settled => assertTrue(settled.contains(1)))
    },
    test("negative bounds are rejected at construction") {
      for {
        size <- BoundedCache.make[String, String](-1, 1.minute).exit
        ttl  <- BoundedCache.make[String, String](1, java.time.Duration.ofSeconds(-1)).exit
      } yield assertTrue(
        size.causeOption.exists(_.defects.exists(_.isInstanceOf[IllegalArgumentException])),
        ttl.causeOption.exists(_.defects.exists(_.isInstanceOf[IllegalArgumentException]))
      )
    },
    test("a late failure cannot remove a replacement after expiry") {
      for {
        cache <- BoundedCache.makeWithZioClock[String, String](10, 1.minute)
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
