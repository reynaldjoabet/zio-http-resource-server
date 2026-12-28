package resourceserver.repository.dpop

import java.time.Instant

import scala.collection.immutable.SortedMap

import zio.{Clock, Ref, UIO, ULayer, URIO, ZLayer}

import resourceserver.model.dpop.ProofId

/**
  * Keeps the used proofs in memory. For one server only: another one does not see them, and would
  * accept the proof again.
  *
  * It has no size limit, because forgetting a proof early would let it be used again. Only proofs
  * that passed all other checks get here, so filling it takes a valid access token.
  */
final class InMemoryUsedProofRepository private (state: Ref[InMemoryUsedProofRepository.State])
    extends UsedProofRepository {

  def markUsed(proofId: ProofId, until: Instant): UIO[Boolean] =
    Clock.instant.flatMap(now =>
      state.modify(_.withoutExpired(expiredBefore = now).markUsed(proofId, until))
    )

  private[dpop] def size: UIO[Int] = state.get.map(_.used.size)

}

object InMemoryUsedProofRepository {

  val layer: ULayer[UsedProofRepository] = ZLayer(make)

  val make: URIO[Any, InMemoryUsedProofRepository] =
    Ref.make(State(Set.empty, SortedMap.empty)).map(new InMemoryUsedProofRepository(_))

  /**
    * The same proofs twice: to find one, and to find those that can be forgotten.
    */
  private final case class State(used: Set[ProofId], byExpiry: SortedMap[Instant, List[ProofId]]) {

    def withoutExpired(expiredBefore: Instant): State = {
      val expired = byExpiry.rangeUntil(expiredBefore)
      if (expired.isEmpty) this
      else State(used -- expired.values.flatten, byExpiry.rangeFrom(expiredBefore))
    }

    def markUsed(proofId: ProofId, until: Instant): (Boolean, State) =
      if (used.contains(proofId)) (false, this)
      else
        (
          true,
          State(used + proofId, byExpiry.updated(until, proofId :: byExpiry.getOrElse(until, Nil)))
        )

  }

}
