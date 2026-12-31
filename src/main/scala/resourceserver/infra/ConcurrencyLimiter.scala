package resourceserver.infra

import zio.*

/**
  * Caps how many requests can wait on a dependency at the same moment so a hanging dependency
  * cannot consume every concurrency slot of the server. Excess callers fail immediately.
  */
final class ConcurrencyLimiter private (waiting: Ref[Int], maxConcurrentWaiters: Int) {

  def limit[E, A](refused: => E)(work: IO[E, A]): IO[E, A] =
    ZIO.acquireReleaseWith(tryEnter)(entered => waiting.update(_ - 1).when(entered))(entered =>
      if (entered) work else ZIO.fail(refused)
    )

  private val tryEnter: UIO[Boolean] =
    waiting.modify(count => if (count < maxConcurrentWaiters) (true, count + 1) else (false, count))

}

object ConcurrencyLimiter {

  def make(maxConcurrentWaiters: Int): UIO[ConcurrencyLimiter] =
    Ref.make(0).map(ConcurrencyLimiter(_, maxConcurrentWaiters))

}
