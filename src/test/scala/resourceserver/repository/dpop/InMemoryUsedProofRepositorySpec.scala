package resourceserver.repository.dpop

import zio.*
import zio.test.*

import resourceserver.model.dpop.ProofId
import resourceserver.model.jose.{JwkThumbprint, JwtId}
import resourceserver.testkit.TestCredentials.now

object InMemoryUsedProofRepositorySpec extends ZIOSpecDefault {

  private val key   = JwkThumbprint("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
  private val other = JwkThumbprint("bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2")
  private val proof = ProofId(key, JwtId("a"))

  def spec = suite("InMemoryUsedProofRepository")(
    test("two clients can use the same jti") {
      for {
        _                           <- TestClock.setTime(now)
        inMemoryUsedProofRepository <- InMemoryUsedProofRepository.make
        first                       <- inMemoryUsedProofRepository.markUsed(proof, now)
        second                      <- inMemoryUsedProofRepository.markUsed(proof.copy(key = other), now)
        again                       <- inMemoryUsedProofRepository.markUsed(proof, now)
      } yield assertTrue(first, second, !again)
    },
    test("an old bucket cannot delete a renewed proof") {
      for {
        _       <- TestClock.setTime(now)
        repo    <- InMemoryUsedProofRepository.make
        _       <- repo.markUsed(proof, now)
        _       <- TestClock.adjust(1.millis)
        renewed <- repo.markUsed(proof, now.plusSeconds(5))
        _       <- TestClock.adjust(2.seconds)
        again   <- repo.markUsed(proof, now.plusSeconds(5))
      } yield assertTrue(renewed, !again)
    },
    test("forgets proofs after their time, and only those") {
      for {
        _                           <- TestClock.setTime(now)
        inMemoryUsedProofRepository <- InMemoryUsedProofRepository.make
        _                           <- inMemoryUsedProofRepository.markUsed(proof, now.plusSeconds(1))
        _                           <- inMemoryUsedProofRepository.markUsed(proof.copy(jti = JwtId("b")), now.plusSeconds(1))
        _                           <- inMemoryUsedProofRepository.markUsed(proof.copy(jti = JwtId("c")), now.plusSeconds(3))
        _                           <- TestClock.setTime(now.plusSeconds(2))
        size                        <- inMemoryUsedProofRepository.size
        again                       <-
          inMemoryUsedProofRepository.markUsed(proof.copy(jti = JwtId("c")), now.plusSeconds(3))
      } yield assertTrue(!again, size == 1)
    }
  )

}
