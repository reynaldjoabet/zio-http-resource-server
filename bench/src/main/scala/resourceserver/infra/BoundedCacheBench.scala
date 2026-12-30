package resourceserver.infra

import java.util.concurrent.TimeUnit

import zio.*

import com.github.benmanes.caffeine.cache.Caffeine
import org.openjdk.jmh.annotations.*

/**
  * Shared hot key. Consume the lookup result as a caller matching on Option would.
  */
@State(org.openjdk.jmh.annotations.Scope.Benchmark)
@BenchmarkMode(Array(Mode.AverageTime))
@OutputTimeUnit(TimeUnit.NANOSECONDS)
class BoundedCacheBench {

  private val key = "token"

  private val direct =
    Caffeine.newBuilder().maximumSize(10000L).expireAfterWrite(5.minutes).build[String, String]()

  private val (system, live) = Unsafe.unsafe { implicit unsafe =>
    Runtime.default.unsafe
      .run(
        for {
          clock  <- ZIO.clock
          system <- BoundedCache.make[String, String](10000L, 5.minutes)
          live   <- BoundedCache.make[String, String](10000L, 5.minutes, Some(clock))
        } yield (system, live)
      )
      .getOrThrowFiberFailure()
  }

  @Setup
  def setup(): Unit = {
    direct.put(key, "claims")
    system.put(key, "claims")
    live.put(key, "claims")
  }

  @Benchmark
  def caffeine(): String = Option(direct.getIfPresent(key)).get

  @Benchmark
  def systemTicker(): String = system.get(key).get

  @Benchmark
  def zioTicker(): String = live.get(key).get

}
