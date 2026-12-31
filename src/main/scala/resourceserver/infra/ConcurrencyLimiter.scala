package resourceserver.infra

import zio.*

/**
  * Caps how many requests can wait on a dependency at the same moment so a hanging dependency
  * cannot consume every concurrency slot of the server. Excess callers fail immediately.
  */
final class ConcurrencyLimiter private (permits: Semaphore) {

  def limit[E, A](rejectionError: => E)(work: IO[E, A]): IO[E, A] =
    permits.tryWithPermit(work).someOrFail(rejectionError)

}

object ConcurrencyLimiter {

  def make(maxConcurrentWaiters: Int): UIO[ConcurrencyLimiter] =
    Semaphore.make(maxConcurrentWaiters.toLong).map(ConcurrencyLimiter(_))

}
