package resourceserver.infra

import java.util.concurrent.RejectedExecutionException

import zio.*
import zio.test.*

object MicroBatcherSpec extends ZIOSpecDefault {

  def spec = suite("MicroBatcher")(
    test("each caller gets the answer for its own item") {
      for {
        commonBatcher <-
          MicroBatcher.scoped[Int, Int](7, 1000)(items => ZIO.yieldNow.as(items.map(_ * 2)))
        doubledValues <- ZIO.foreachPar(Chunk.range(0, 1000))(commonBatcher.submit)
      } yield assertTrue(doubledValues == Chunk.range(0, 1000).map(_ * 2))
    },
    test("sends one item at once, and what arrives in the meantime together") {
      for {
        sent          <- Queue.unbounded[Chunk[Int]]
        gate          <- Promise.make[Nothing, Unit]
        commonBatcher <-
          MicroBatcher.scoped[Int, Int](3, 10)(items => sent.offer(items) *> gate.await.as(items))
        first  <- commonBatcher.submit(0).fork
        alone  <- sent.take
        others <- ZIO.foreach(Chunk(1, 2, 3, 4))(item =>
                    commonBatcher.submit(item).fork <* waitUntilSuspended
                  )
        _       <- gate.succeed(())
        batches <- sent.take.zip(sent.take)
        results <- ZIO.foreach(first +: others)(_.join)
      } yield assertTrue(
        alone == Chunk(0),
        batches == (Chunk(1, 2, 3), Chunk(4)),
        results == Chunk(0, 1, 2, 3, 4)
      )
    },
    test("a call that fails, dies or answers too little fails its callers and not the next ones") {
      for {
        commonBatcher <- MicroBatcher.scoped[Int, Int](10, 10) {
                           case Chunk(1) => ZIO.fail(IllegalStateException("failed"))
                           case Chunk(2) => ZIO.dieMessage("died")
                           case Chunk(3) => throw IllegalStateException("thrown")
                           case Chunk(4) => ZIO.succeed(Chunk.empty)
                           case items    => ZIO.succeed(items)
                         }
        wrong <- ZIO.foreach(Chunk(1, 2, 3, 4))(commonBatcher.submit(_).either)
        right <- commonBatcher.submit(5)
      } yield assertTrue(wrong.forall(_.isLeft), right == 5)
    },
    test("fails at once when too many wait") {
      for {
        started       <- Promise.make[Nothing, Unit]
        commonBatcher <-
          MicroBatcher.scoped[Int, Int](1, 2)(_ => started.succeed(()) *> ZIO.never)
        _              <- commonBatcher.submit(0).fork *> started.await
        _              <- ZIO.foreachDiscard(1 to 2)(commonBatcher.submit(_).fork *> waitUntilSuspended)
        overflowResult <- commonBatcher.submit(3).either
      } yield assertTrue(
        overflowResult.left.toOption.exists {
          case _: RejectedExecutionException => true
          case _                             => false
        }
      )
    },
    test("a caller that gives up does not stop the call for the others") {
      for {
        started       <- Promise.make[Nothing, Unit]
        finish        <- Promise.make[Nothing, Unit]
        commonBatcher <- MicroBatcher.scoped[Int, Int](10, 10)(items =>
                           started.succeed(()) *> finish.await.as(items)
                         )
        gone        <- commonBatcher.submit(0).fork
        _           <- started.await
        other       <- commonBatcher.submit(1).fork
        _           <- gone.interrupt
        _           <- finish.succeed(())
        otherResult <- other.join
      } yield assertTrue(otherResult == 1)
    },
    test("queued and late callers are rejected before the active call finishes cleaning up") {
      def rejected(exit: Option[Exit[Throwable, Int]]): Boolean =
        exit
          .flatMap(_.causeOption)
          .flatMap(_.failureOption)
          .exists(_.isInstanceOf[RejectedExecutionException])

      for {
        scope    <- ZIO.scopeWith(_.fork)
        started  <- Promise.make[Nothing, Unit]
        cleaning <- Promise.make[Nothing, Unit]
        finish   <- Promise.make[Nothing, Unit]
        batcher  <-
          scope.extend(
            MicroBatcher.scoped[Int, Int](2, 2)(_ =>
              (started.succeed(()) *> ZIO.never).onInterrupt(cleaning.succeed(()) *> finish.await)
            )
          )
        active     <- batcher.submit(1).fork
        _          <- started.await
        queued     <- batcher.submit(2).fork
        _          <- waitUntilSuspended
        closing    <- scope.close(Exit.unit).fork
        _          <- cleaning.await
        late       <- batcher.submit(3).fork
        _          <- waitUntilSuspended
        queuedExit <- queued.poll
        lateExit   <- late.poll
        _          <- finish.succeed(())
        _          <- closing.join
        activeExit <- active.await
      } yield assertTrue(rejected(queuedExit), rejected(lateExit), activeExit.isFailure)
    },
    test("a wrong result count fails the whole batch before any caller gets an answer") {
      for {
        started <- Promise.make[Nothing, Unit]
        finish  <- Promise.make[Nothing, Unit]
        batcher <- MicroBatcher.scoped[Int, Int](2, 2) {
                     case Chunk(0)    => started.succeed(()) *> finish.await.as(Chunk(0))
                     case Chunk(1, 2) => ZIO.succeed(Chunk(1))
                     case items       => ZIO.succeed(items)
                   }
        first   <- batcher.submit(0).fork
        _       <- started.await
        pending <- ZIO.foreach(List(1, 2))(n => batcher.submit(n).fork <* waitUntilSuspended)
        _       <- finish.succeed(())
        _       <- first.join
        results <- ZIO.foreach(pending)(_.await)
        next    <- batcher.submit(3)
      } yield assertTrue(results.forall(_.isFailure), next == 3)
    },
    test("callers that still wait when the scope closes get a failure") {
      for {
        scope         <- ZIO.scopeWith(_.fork)
        started       <- Promise.make[Nothing, Unit]
        commonBatcher <-
          scope.extend(
            MicroBatcher.scoped[Int, Int](10, 10)(_ => started.succeed(()) *> ZIO.never)
          )
        waiting     <- commonBatcher.submit(0).fork
        _           <- started.await
        queued      <- commonBatcher.submit(1).fork
        _           <- waitUntilSuspended
        _           <- scope.close(Exit.unit)
        waitingExit <- waiting.await
        queuedExit  <- queued.await
        late        <- commonBatcher.submit(2).either
      } yield assertTrue(
        waitingExit.isFailure,
        queuedExit.causeOption.exists(
          _.failureOption.exists(_.isInstanceOf[RejectedExecutionException])
        ),
        late.left.toOption.exists(_.isInstanceOf[RejectedExecutionException])
      )
    }
  ) @@ TestAspect.timeout(20.seconds)

  // TestClock waits for the callers to suspend on their answers without advancing time.
  private val waitUntilSuspended: UIO[Unit] = TestClock.adjust(Duration.Zero)

}
