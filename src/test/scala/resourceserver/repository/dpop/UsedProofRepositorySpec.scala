package resourceserver.repository.dpop

import zio.*
import zio.test.*

import resourceserver.infra.PostgresDatabase
import resourceserver.model.dpop.DpopReplayKey
import resourceserver.model.jose.{JwkThumbprint, JwtId}
import resourceserver.testkit.TestDatabase

/**
  * What every [[UsedProofRepository]] has to do, checked on each of them.
  */
object UsedProofRepositorySpec extends ZIOSpecDefault {

  private val key   = JwkThumbprint("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
  private val other = JwkThumbprint("bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2")
  private val proof = DpopReplayKey(key, JwtId("a"))

  private val postgres: ZIO[Scope, Throwable, UsedProofRepository] =
    TestDatabase
      .scoped()
      .flatMap(database => PostgresDatabase.scoped(database.config))
      .flatMap(PostgresUsedProofRepository.scoped)

  private def contract(name: String)(
      make: ZIO[Scope, Throwable, UsedProofRepository]
  ) =
    suite(name)(
      test("accepts a proof once, and the same jti of another client or another jti") {
        for {
          usedProofRepository <- make
          expiresAt           <- Clock.instant.map(_.plusSeconds(60))
          first               <- usedProofRepository.recordIfUnused(proof, expiresAt)
          again               <- usedProofRepository.recordIfUnused(proof, expiresAt)
          client              <- usedProofRepository.recordIfUnused(proof.copy(jkt = other), expiresAt)
          jti                 <- usedProofRepository.recordIfUnused(proof.copy(jti = JwtId("b")), expiresAt)
        } yield assertTrue(first, !again, client, jti)
      },
      test("of many calls at the same moment, one is the first") {
        for {
          usedProofRepository <- make
          expiresAt           <- Clock.instant.map(_.plusSeconds(60))
          firstUseFlags       <-
            ZIO.foreachPar(1 to 100)(_ => usedProofRepository.recordIfUnused(proof, expiresAt))
        } yield assertTrue(firstUseFlags.count(identity) == 1)
      },
      test("of many proofs that are each sent several times at the same moment, one is the first") {
        // Enough for several batches, each with the same proofs
        val sentProofs =
          Chunk.fromIterable(1 to 3000).map(n => proof.copy(jti = JwtId.assume(s"${n % 300}")))
        for {
          usedProofRepository <- make
          expiresAt           <- Clock.instant.map(_.plusSeconds(60))
          firstUses           <-
            ZIO.foreachPar(sentProofs)(sentProof =>
              usedProofRepository.recordIfUnused(sentProof, expiresAt).map(sentProof.jti -> _)
            )
        } yield assertTrue(
          firstUses
            .collect { case (jti, true) => jti }
            .sorted[String] == sentProofs.map(_.jti).distinct.sorted[String]
        )
      }
    )

  def spec = suite("UsedProofRepository")(
    contract("in memory")(InMemoryUsedProofRepository.make),
    contract("in PostgreSQL")(postgres)
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging

}
