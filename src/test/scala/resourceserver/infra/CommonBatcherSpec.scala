package resourceserver.infra

import java.util.concurrent.RejectedExecutionException

import zio.*
import zio.test.*

object CommonBatcherSpec extends ZIOSpecDefault {

  def spec = suite("CommonBatcher")(
    test("each caller gets the answer for its own item") {
      for {
        commonBatcher <-
          CommonBatcher.scoped[Int, Int](7, 1000)(items => ZIO.yieldNow.as(items.map(_ * 2)))
        doubledValues <- ZIO.foreachPar(Chunk.range(0, 1000))(commonBatcher.attemptCall)
      } yield assertTrue(doubledValues == Chunk.range(0, 1000).map(_ * 2))
    },
    test("sends one item at once, and what arrives in the meantime together") {
      for {
        sent          <- Queue.unbounded[Chunk[Int]]
        gate          <- Promise.make[Nothing, Unit]
        commonBatcher <-
          CommonBatcher.scoped[Int, Int](3, 10)(items => sent.offer(items) *> gate.await.as(items))
        first  <- commonBatcher.attemptCall(0).fork
        alone  <- sent.take
        others <- ZIO.foreach(Chunk(1, 2, 3, 4))(item =>
                    commonBatcher.attemptCall(item).fork <* waitUntilSuspended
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
        commonBatcher <- CommonBatcher.scoped[Int, Int](10, 10) {
                           case Chunk(1) => ZIO.fail(IllegalStateException("failed"))
                           case Chunk(2) => ZIO.dieMessage("died")
                           case Chunk(3) => throw IllegalStateException("thrown")
                           case Chunk(4) => ZIO.succeed(Chunk.empty)
                           case items    => ZIO.succeed(items)
                         }
        wrong <- ZIO.foreach(Chunk(1, 2, 3, 4))(commonBatcher.attemptCall(_).either)
        right <- commonBatcher.attemptCall(5)
      } yield assertTrue(wrong.forall(_.isLeft), right == 5)
    },
    test("fails at once when too many wait") {
      for {
        started       <- Promise.make[Nothing, Unit]
        commonBatcher <-
          CommonBatcher.scoped[Int, Int](1, 2)(_ => started.succeed(()) *> ZIO.never)
        _              <- commonBatcher.attemptCall(0).fork *> started.await
        _              <- ZIO.foreachDiscard(1 to 2)(commonBatcher.attemptCall(_).fork *> waitUntilSuspended)
        overflowResult <- commonBatcher.attemptCall(3).either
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
        commonBatcher <- CommonBatcher.scoped[Int, Int](10, 10)(items =>
                           started.succeed(()) *> finish.await.as(items)
                         )
        gone        <- commonBatcher.attemptCall(0).fork
        _           <- started.await
        other       <- commonBatcher.attemptCall(1).fork
        _           <- gone.interrupt
        _           <- finish.succeed(())
        otherResult <- other.join
      } yield assertTrue(otherResult == 1)
    },
    test("callers that still wait when the scope closes get a failure") {
      for {
        scope         <- ZIO.scopeWith(_.fork)
        started       <- Promise.make[Nothing, Unit]
        commonBatcher <-
          scope.extend(
            CommonBatcher.scoped[Int, Int](10, 10)(_ => started.succeed(()) *> ZIO.never)
          )
        waiting     <- commonBatcher.attemptCall(0).fork
        _           <- started.await
        queued      <- commonBatcher.attemptCall(1).fork
        _           <- waitUntilSuspended
        _           <- scope.close(Exit.unit)
        waitingExit <- waiting.await
        queuedExit  <- queued.await
        late        <- commonBatcher.attemptCall(2).either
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
