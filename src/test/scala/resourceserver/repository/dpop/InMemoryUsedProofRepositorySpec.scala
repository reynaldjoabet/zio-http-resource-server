package resourceserver.repository.dpop

import zio.*
import zio.test.*

import resourceserver.model.dpop.DpopReplayKey
import resourceserver.model.jose.{JwkThumbprint, JwtId}
import resourceserver.testkit.TestCredentials.now

object InMemoryUsedProofRepositorySpec extends ZIOSpecDefault {

  private val key   = JwkThumbprint("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
  private val other = JwkThumbprint("bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2")
  private val proof = DpopReplayKey(key, JwtId("a"))

  def spec = suite("InMemoryUsedProofRepository")(
    test("two clients can use the same jti") {
      for {
        _                           <- TestClock.setTime(now)
        inMemoryUsedProofRepository <- InMemoryUsedProofRepository.make
        first                       <- inMemoryUsedProofRepository.recordIfUnused(proof, now)
        second                      <- inMemoryUsedProofRepository.recordIfUnused(proof.copy(jkt = other), now)
        again                       <- inMemoryUsedProofRepository.recordIfUnused(proof, now)
      } yield assertTrue(first, second, !again)
    },
    test("an old bucket cannot delete a renewed proof") {
      for {
        _       <- TestClock.setTime(now)
        repo    <- InMemoryUsedProofRepository.make
        _       <- repo.recordIfUnused(proof, now)
        _       <- TestClock.adjust(1.millis)
        renewed <- repo.recordIfUnused(proof, now.plusSeconds(5))
        _       <- TestClock.adjust(2.seconds)
        again   <- repo.recordIfUnused(proof, now.plusSeconds(5))
      } yield assertTrue(renewed, !again)
    },
    test("forgets proofs after their time, and only those") {
      for {
        _                           <- TestClock.setTime(now)
        inMemoryUsedProofRepository <- InMemoryUsedProofRepository.make
        _                           <- inMemoryUsedProofRepository.recordIfUnused(proof, now.plusSeconds(1))
        _                           <- inMemoryUsedProofRepository.recordIfUnused(
               proof.copy(jti = JwtId("b")),
               now.plusSeconds(1)
             )
        _ <- inMemoryUsedProofRepository.recordIfUnused(
               proof.copy(jti = JwtId("c")),
               now.plusSeconds(3)
             )
        _     <- TestClock.setTime(now.plusSeconds(2))
        size  <- inMemoryUsedProofRepository.size
        again <-
          inMemoryUsedProofRepository
            .recordIfUnused(proof.copy(jti = JwtId("c")), now.plusSeconds(3))
      } yield assertTrue(!again, size == 1)
    }
  )

}
