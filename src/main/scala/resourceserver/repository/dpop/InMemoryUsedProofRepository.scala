package resourceserver.repository.dpop

import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.ArrayList

import zio.*

import resourceserver.model.dpop.DpopReplayKey

/**
  * Keeps the used proofs in memory. For one server only: another one does not see them, and would
  * accept the proof again.
  *
  * It has no size limit, because forgetting a proof early would let it be used again. Only proofs
  * that passed all other checks get here, so filling it takes a valid access token.
  */
final class InMemoryUsedProofRepository private (
    used: ConcurrentHashMap[DpopReplayKey, Instant]
) extends UsedProofRepository {

  // Mutations for a second are serialized by compute/remove. Once detached a bucket is immutable.
  private val buckets = ConcurrentHashMap[Long, ArrayList[DpopReplayKey]]()

  def recordIfUnused(replayKey: DpopReplayKey, expiresAt: Instant): UIO[Boolean] =
    Clock.instant.flatMap { now =>
      ZIO.succeed {
        var accepted = false
        val _        = used.compute(
          replayKey,
          (_, existing) =>
            if (existing == null || existing.isBefore(now)) {
              accepted = true
              expiresAt
            } else existing
        )
        if (accepted) {
          val _ = buckets.compute(
            expiresAt.getEpochSecond,
            (_, previous) => {
              val bucket = if (previous == null) ArrayList[DpopReplayKey]() else previous
              val _      = bucket.add(replayKey)
              bucket
            }
          )
        }
        accepted
      }
    }

  private def sweep(now: Instant): Unit = {
    val seconds = buckets.keySet.iterator
    while (seconds.hasNext) {
      val second = seconds.next()
      if (second < now.getEpochSecond) {
        val bucket = buckets.remove(second)
        if (bucket != null) {
          val entries = bucket.iterator()
          while (entries.hasNext) {
            val id     = entries.next()
            val expiry = used.get(id)
            if (expiry != null && expiry.isBefore(now)) {
              val _ = used.remove(id, expiry)
            }
          }
        }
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
