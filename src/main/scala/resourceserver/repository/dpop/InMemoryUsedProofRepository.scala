package resourceserver.repository.dpop

import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

import zio.*

import resourceserver.model.dpop.ProofId

/**
  * Keeps the used proofs in memory. For one server only: another one does not see them, and would
  * accept the proof again.
  *
  * It has no size limit, because forgetting a proof early would let it be used again. Only proofs
  * that passed all other checks get here, so filling it takes a valid access token.
  */
final class InMemoryUsedProofRepository private (
    used: ConcurrentHashMap[ProofId, Instant]
) extends UsedProofRepository {

  def markUsed(proofId: ProofId, until: Instant): UIO[Boolean] =
    Clock.instant.flatMap { now =>
      ZIO.succeed {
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

  private def sweep(now: Instant): Unit = {
    val iter = used.entrySet.iterator
    while (iter.hasNext) {
      val entry  = iter.next()
      val expiry = entry.getValue
      // A concurrent markUsed may already have renewed this proof.
      if (expiry.isBefore(now)) {
        val _ = used.remove(entry.getKey, expiry)
      }
    }
  }

  private[dpop] def size: UIO[Int] = ZIO.succeed(used.size)

}

object InMemoryUsedProofRepository {

  val layer: ULayer[UsedProofRepository] = ZLayer.scoped(make)

  val make: URIO[Scope, InMemoryUsedProofRepository] =
    for {
      repo <- ZIO.succeed(InMemoryUsedProofRepository(ConcurrentHashMap()))
      _    <- Clock.instant.map(repo.sweep).schedule(Schedule.spaced(1.second)).forkScoped
    } yield repo

}
