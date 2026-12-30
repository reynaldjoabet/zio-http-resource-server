package resourceserver.repository.dpop

import zio.*
import zio.test.*

import resourceserver.infra.CommonDatabase
import resourceserver.model.dpop.ProofId
import resourceserver.model.jose.{JwkThumbprint, JwtId}
import resourceserver.testkit.TestDatabase

/**
  * What every [[UsedProofRepository]] has to do, checked on each of them.
  */
object UsedProofRepositorySpec extends ZIOSpecDefault {

  private val key   = JwkThumbprint("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
  private val other = JwkThumbprint("bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2")
  private val proof = ProofId(key, JwtId("a"))

  private val postgres: ZIO[Scope, Throwable, UsedProofRepository] =
    TestDatabase
      .scoped()
      .flatMap(database => CommonDatabase.scoped(database.config))
      .flatMap(PostgresUsedProofRepository.scoped)

  private def contract(name: String)(
      make: ZIO[Scope, Throwable, UsedProofRepository]
  ) =
    suite(name)(
      test("accepts a proof once, and the same jti of another client or another jti") {
        for {
          usedProofRepository <- make
          until               <- Clock.instant.map(_.plusSeconds(60))
          first               <- usedProofRepository.markUsed(proof, until)
          again               <- usedProofRepository.markUsed(proof, until)
          client              <- usedProofRepository.markUsed(proof.copy(key = other), until)
          jti                 <- usedProofRepository.markUsed(proof.copy(jti = JwtId("b")), until)
        } yield assertTrue(first, !again, client, jti)
      },
      test("of many calls at the same moment, one is the first") {
        for {
          usedProofRepository <- make
          until               <- Clock.instant.map(_.plusSeconds(60))
          firstUseFlags       <- ZIO.foreachPar(1 to 100)(_ => usedProofRepository.markUsed(proof, until))
        } yield assertTrue(firstUseFlags.count(identity) == 1)
      }
    )

  def spec = suite("UsedProofRepository")(
    contract("in memory")(InMemoryUsedProofRepository.make),
    contract("in PostgreSQL")(postgres)
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging

}
