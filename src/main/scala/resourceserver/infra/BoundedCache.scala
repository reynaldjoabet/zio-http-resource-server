package resourceserver.infra

import zio.*
import zio.metrics.Metric

import com.github.benmanes.caffeine.cache.{Cache, Caffeine, Ticker}

/**
  * Entries expire a fixed time after each write. Run these synchronous operations inside the
  * caller's ZIO effect.
  */
private[resourceserver] final class BoundedCache[K <: AnyRef, V <: AnyRef] private (
    cache: Cache[K, V]
) {

  def observe(label: String): URIO[Scope, Unit] = {
    val entries   = Metric.gauge("cache_entries").tagged("cache", label)
    val evictions = Metric.counter("cache_evictions_total").tagged("cache", label)
    for {
      previous <- Ref.make(0L)
      _        <- (for {
             current <- ZIO.succeed(cache.stats().evictionCount())
             last    <- previous.getAndSet(current)
             _       <- evictions.incrementBy(current - last)
             _       <- entries.set(cache.estimatedSize().toDouble)
           } yield ()).repeat(Schedule.spaced(5.seconds)).forkScoped
    } yield ()
  }

  def get(key: K): Option[V] = Option(cache.getIfPresent(key))

  def put(key: K, value: V): Unit = cache.put(key, value)

  def invalidate(key: K): Unit = cache.invalidate(key)

  /**
    * Atomically insert the value or return the value already present.
    */
  def putIfAbsent(key: K, value: V): Option[V] =
    Option(cache.asMap.putIfAbsent(key, value))

  def removeIfEqual(key: K, expected: V): Boolean =
    cache.asMap.remove(key, expected)

}

private[resourceserver] object BoundedCache {

  // One unit of capacity admits at most 2 KiB of payload, with a minimum of one unit per entry.
  def weighted[K <: AnyRef, V <: AnyRef](
      maximumUnits: Long,
      ttl: Duration,
      ticker: Ticker = Ticker.systemTicker()
  )(
      bytes: (K, V) => Int
  ): BoundedCache[K, V] = new BoundedCache(
    Caffeine
      .newBuilder()
      .maximumWeight(Math.multiplyExact(maximumUnits, 2048L))
      .weigher[K, V]((key, value) => math.max(2048, bytes(key, value)))
      .ticker(ticker)
      .recordStats()
      .expireAfterWrite(ttl)
      .build[K, V]()
  )

  def make[K <: AnyRef, V <: AnyRef](
      maximumSize: Long,
      expireAfterWrite: Duration
  ): UIO[BoundedCache[K, V]] =
    ZIO.succeed(build(maximumSize, expireAfterWrite, Ticker.systemTicker()))

  val zioTicker: UIO[Ticker] =
    ZIO.clockWith(clock => ZIO.succeed(() => Unsafe.unsafely(clock.unsafe.nanoTime())))

  /**
    * Capture the current ZIO clock once so expiry follows TestClock in tests.
    */
  def makeWithZioClock[K <: AnyRef, V <: AnyRef](
      maximumSize: Long,
      expireAfterWrite: Duration
  ): UIO[BoundedCache[K, V]] =
    zioTicker.map(build(maximumSize, expireAfterWrite, _))

  private def build[K <: AnyRef, V <: AnyRef](
      maximumSize: Long,
      expireAfterWrite: Duration,
      ticker: Ticker
  ): BoundedCache[K, V] =
    new BoundedCache(
      Caffeine
        .newBuilder()
        .maximumSize(maximumSize)
        .expireAfterWrite(expireAfterWrite)
        .ticker(ticker)
        .build[K, V]()
    )

}
