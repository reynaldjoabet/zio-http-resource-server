package resourceserver.infra

import zio.*

import com.github.benmanes.caffeine.cache.{Cache, Caffeine, Ticker}

/**
  * Entries expire a fixed time after each write. Run these synchronous operations inside the
  * caller's ZIO effect.
  */
private[resourceserver] final class BoundedCache[K <: AnyRef, V <: AnyRef] private (
    cache: Cache[K, V]
) {

  def get(key: K): Option[V] = Option(cache.getIfPresent(key))

  def put(key: K, value: V): Unit = cache.put(key, value)

  /**
    * Atomically insert the value or return the value already present.
    */
  def putIfAbsent(key: K, value: V): Option[V] =
    Option(cache.asMap.putIfAbsent(key, value))

  def removeIfEqual(key: K, expected: V): Boolean =
    cache.asMap.remove(key, expected)

}

private[resourceserver] object BoundedCache {

  def make[K <: AnyRef, V <: AnyRef](
      maximumSize: Long,
      expireAfterWrite: Duration
  ): UIO[BoundedCache[K, V]] =
    ZIO.succeed(build(maximumSize, expireAfterWrite, Ticker.systemTicker()))

  /**
    * Capture the current ZIO clock once so expiry follows TestClock in tests.
    */
  def makeWithZioClock[K <: AnyRef, V <: AnyRef](
      maximumSize: Long,
      expireAfterWrite: Duration
  ): UIO[BoundedCache[K, V]] =
    ZIO.clockWith { clock =>
      ZIO.succeed(
        build(maximumSize, expireAfterWrite, () => Unsafe.unsafely(clock.unsafe.nanoTime()))
      )
    }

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
