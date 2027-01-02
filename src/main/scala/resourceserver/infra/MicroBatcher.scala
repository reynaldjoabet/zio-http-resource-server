package resourceserver.infra

import java.util.concurrent.RejectedExecutionException

import zio.*

/**
  * Answers many calls of the same kind with one call to something that is slow for each call and
  * not for each item, such as a database.
  *
  * Nothing waits for a batch to become full: with little to do, each item is sent alone and at
  * once. Only what arrives while a batch is on its way is put together in the next one, and so the
  * batches grow just when that helps.
  */
final class MicroBatcher[A, B] private (
    queue: Queue[MicroBatcher.Waiting[A, B]],
    closed: Ref[Boolean]
) {

  private def closedFailure = RejectedExecutionException("Batcher closed")

  private val rejectPending: UIO[Unit] =
    queue.takeAll.flatMap { pending =>
      val failure = closedFailure
      ZIO.foreachDiscard(pending)(_.resultPromise.fail(failure))
    }.uninterruptible

  private val close          = closed.set(true) *> rejectPending
  private val rejectIfClosed = rejectPending.whenZIO(closed.get)

  /**
    * The answer for this item. Fails when its batch fails, the queue is full or the batcher closes.
    */
  def submit(item: A): Task[B] =
    for {
      resultPromise <- Promise.make[Throwable, B]
      enqueued      <- queue.offer(MicroBatcher.Waiting(item, resultPromise))
      _             <- ZIO.fail(RejectedExecutionException("Too many calls wait")).unless(enqueued)
      // An offer can race with the final drain. Check after offering so neither misses it.
      _      <- rejectIfClosed
      result <- resultPromise.await
    } yield result

}

object MicroBatcher {

  private final case class Waiting[A, B](item: A, resultPromise: Promise[Throwable, B])

  /**
    * Works until the scope closes, and sends one batch after the other.
    *
    * @param maxBatch
    *   how many items one batch can have
    * @param capacity
    *   how many items can wait. One more fails at once and does not wait, because the caller would
    *   have given up before its turn
    * @param callAll
    *   gets at least one item, and gives one answer for each in the same order. It needs a time
    *   limit of its own
    */
  def scoped[A, B](maxBatch: Int, capacity: Int)(
      callAll: Chunk[A] => Task[Chunk[B]]
  ): URIO[Scope, MicroBatcher[A, B]] = {

    def completeBatch(batch: Chunk[Waiting[A, B]], exit: Exit[Throwable, Chunk[B]]): UIO[Unit] =
      exit match {
        case Exit.Success(results) if results.size == batch.size =>
          // Check the count first, then match by position without allocating a pair per caller.
          ZIO.loopDiscard(0)(_ < batch.size, _ + 1)(i => batch(i).resultPromise.succeed(results(i)))
        case Exit.Success(results) =>
          failAll(
            batch,
            IllegalStateException(s"${batch.size} items got ${results.size} answers")
          )
        case Exit.Failure(cause) => failAll(batch, cause.squash)
      }

    def failAll(batch: Chunk[Waiting[A, B]], failure: Throwable): UIO[Unit] =
      ZIO.foreachDiscard(batch)(_.resultPromise.fail(failure))

    for {
      queue  <- Queue.dropping[Waiting[A, B]](capacity)
      closed <- Ref.make(false)
      batcher = MicroBatcher(queue, closed)
      // What was taken is always answered, also when the call dies or the scope closes
      worker =
        ZIO.uninterruptibleMask(restore =>
          restore(queue.takeBetween(1, maxBatch)).flatMap(batch =>
            // The worker can take a batch just as close starts draining the queue.
            closed.get.flatMap {
              case true  => failAll(batch, batcher.closedFailure)
              case false =>
                restore(ZIO.suspend(callAll(batch.map(_.item)))).exit
                  .flatMap(completeBatch(batch, _))
            }
          )
        )
      _ <- worker.forever.forkScoped
      // Finalizers run in reverse order. Reject waiting callers before worker cleanup can block.
      _ <- ZIO.addFinalizer(batcher.close)
    } yield batcher
  }

}
