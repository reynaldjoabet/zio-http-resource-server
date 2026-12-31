package resourceserver.repository.dpop

import java.time.Instant

import zio.IO

import resourceserver.model.dpop.DpopReplayKey
import resourceserver.model.error.AuthError

/**
  * The proofs that were used, so that a stolen one cannot be sent again (RFC 9449 section 11.1).
  */
trait UsedProofRepository {

  /**
    * Marks the proof as used until this time, that moment included. `true` when this was its first
    * use, `false` when it was used before (a replay). Both in one step: of several calls at the
    * same moment, exactly one gets `true`.
    */
  def recordIfUnused(
      replayKey: DpopReplayKey,
      expiresAt: Instant
  ): IO[AuthError.DependencyUnavailable, Boolean]

}
