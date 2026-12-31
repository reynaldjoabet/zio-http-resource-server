package resourceserver.repository.dpop

import java.time.Instant
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.ConcurrentHashMap

import zio.{Clock, UIO, ULayer, URIO, ZIO, ZLayer}

import resourceserver.model.dpop.ProofId

/**
  * Keeps the used proofs in memory. For one server only: another one does not see them, and would
  * accept the proof again.
  *
  * It has no size limit, because forgetting a proof early would let it be used again. Only proofs
  * that passed all other checks get here, so filling it takes a valid access token.
  */
final class InMemoryUsedProofRepository private (
    used: ConcurrentHashMap[ProofId, Instant],
    lastSweepSecond: AtomicLong
) extends UsedProofRepository {

  def markUsed(proofId: ProofId, until: Instant): UIO[Boolean] =
    Clock.instant.flatMap { now =>
      ZIO.succeed {
        maybeSweep(now)
        var accepted = false
        val _        = used.compute(
          proofId,
          (_, existing) =>
            if (existing == null || existing.isBefore(now)) {
              accepted = true
              until
            } else existing
        )
        accepted
      }
    }

  private def maybeSweep(now: Instant): Unit = {
    val sec  = now.getEpochSecond
    val prev = lastSweepSecond.get
    if (sec > prev && lastSweepSecond.compareAndSet(prev, sec)) {
      val iter = used.entrySet.iterator
      while (iter.hasNext)
        if (iter.next.getValue.isBefore(now)) iter.remove()
    }
  }

  private[dpop] def size: UIO[Int] = ZIO.succeed(used.size)

}

object InMemoryUsedProofRepository {

  val layer: ULayer[UsedProofRepository] = ZLayer(make)

  val make: URIO[Any, InMemoryUsedProofRepository] =
    ZIO.succeed(InMemoryUsedProofRepository(ConcurrentHashMap(), AtomicLong(Long.MinValue)))

}
