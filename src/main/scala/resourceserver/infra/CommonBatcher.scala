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
final class CommonBatcher[A, B] private (queue: Queue[CommonBatcher.Waiting[A, B]]) {

  /**
    * The answer for this item. Fails when its batch fails, and at once when too many items wait.
    */
  def attemptCall(item: A): Task[B] =
    for {
      answer   <- Promise.make[Throwable, B]
      enqueued <- queue.offer(CommonBatcher.Waiting(item, answer))
      _        <- ZIO.fail(RejectedExecutionException("Too many calls wait")).unless(enqueued)
      result   <- answer.await
    } yield result

}

object CommonBatcher {

  private final case class Waiting[A, B](item: A, answer: Promise[Throwable, B])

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
  ): URIO[Scope, CommonBatcher[A, B]] = {

    def answerAll(batch: Chunk[Waiting[A, B]], exit: Exit[Throwable, Chunk[B]]): UIO[Unit] =
      exit match {
        case Exit.Success(answers) if answers.size == batch.size =>
          ZIO.foreachDiscard(batch.zip(answers))((waiting, result) =>
            waiting.answer.succeed(result)
          )
        case Exit.Success(answers) =>
          failAll(
            batch,
            IllegalStateException(s"${batch.size} items got ${answers.size} answers")
          )
        case Exit.Failure(cause) => failAll(batch, cause.squash)
      }

    def failAll(batch: Chunk[Waiting[A, B]], failure: Throwable): UIO[Unit] =
      ZIO.foreachDiscard(batch)(_.answer.fail(failure))

    for {
      queue <- Queue.dropping[Waiting[A, B]](capacity)
      // What was taken is always answered, also when the call dies or the scope closes
      worker =
        ZIO.uninterruptibleMask(restore =>
          restore(queue.takeBetween(1, maxBatch)).flatMap(batch =>
            restore(ZIO.suspend(callAll(batch.map(_.item)))).exit.flatMap(answerAll(batch, _))
          )
        )
      _ <- worker.forever.forkScoped
    } yield CommonBatcher(queue)
  }

}
