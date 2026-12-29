package resourceserver.infra

import zio.*
import zio.metrics.*

/**
  * Counts how often a cache already had what was looked up, which says whether it is large enough.
  *
  * @param label
  *   the name of the cache in the metrics. Dashboards and alerts use it
  */
final class CommonCacheCounter private (label: String) {

  private[resourceserver] val hits: Metric.Counter[Long]   = counter("hit")
  private[resourceserver] val misses: Metric.Counter[Long] = counter("miss")

  val countHit: UIO[Unit]  = hits.increment
  val countMiss: UIO[Unit] = misses.increment

  private def counter(result: String): Metric.Counter[Long] =
    Metric
      .counter("cache_lookups_total", "Lookups in the caches, by whether they had the answer")
      .tagged("cache", label)
      .tagged("result", result)

}

object CommonCacheCounter {

  /**
    * Only the lookups of valid tokens: anybody can send others, and they are never remembered.
    */
  val AccessTokens: CommonCacheCounter = CommonCacheCounter("access_tokens")

  /**
    * A request that waits for the call of another one is a hit, so each miss is one call.
    */
  val Introspection: CommonCacheCounter = CommonCacheCounter("introspection")

}
