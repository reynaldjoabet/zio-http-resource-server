package resourceserver.infra

import java.util.concurrent.ConcurrentHashMap

import zio.*

/**
  * Limits active concurrent requests per key (such as OAuth `client_id`) so a single noisy client
  * cannot occupy every slot of `MAX_CONCURRENT_REQUESTS`. Uses per-bucket atomic `compute` updates
  * and removes idle keys so memory stays bounded by active clients.
  */
final class KeyedConcurrencyLimiter[K <: AnyRef] private (
    counts: ConcurrentHashMap[K, Integer],
    maxPerKey: Int
) {

  def limit[R, E, A](key: K, rejectionError: => E)(work: ZIO[R, E, A]): ZIO[R, E, A] =
    ZIO.acquireReleaseWith(enter(key))(entered => leave(key).when(entered))(entered =>
      if (entered) work else ZIO.fail(rejectionError)
    )

  private def enter(key: K): UIO[Boolean] = ZIO.succeed {
    var admitted = false
    val _        = counts.compute(
      key,
      (_, current) => {
        val count = if (current == null) 0 else current.intValue
        if (count < maxPerKey) {
          admitted = true
          Integer.valueOf(count + 1)
        } else current
      }
    )
    admitted
  }

  private def leave(key: K): UIO[Unit] = ZIO.succeed {
    val _ = counts.computeIfPresent(
      key,
      (_, current) => {
        val next = current.intValue - 1
        if (next > 0) Integer.valueOf(next) else null
      }
    )
  }

}

object KeyedConcurrencyLimiter {

  def make[K <: AnyRef](maxPerKey: Int): UIO[KeyedConcurrencyLimiter[K]] =
    ZIO.succeed(new KeyedConcurrencyLimiter[K](ConcurrentHashMap(), maxPerKey))

}
