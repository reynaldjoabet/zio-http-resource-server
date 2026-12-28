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
        first                       <- inMemoryUsedProofRepository.useOnce(proof, now)
        second                      <- inMemoryUsedProofRepository.useOnce(proof.copy(key = other), now)
        again                       <- inMemoryUsedProofRepository.useOnce(proof, now)
      } yield assertTrue(first, second, !again)
    },
    test("forgets proofs after their time, and only those") {
      for {
        _                           <- TestClock.setTime(now)
        inMemoryUsedProofRepository <- InMemoryUsedProofRepository.make
        _                           <- inMemoryUsedProofRepository.useOnce(proof, now.plusSeconds(1))
        _                           <- inMemoryUsedProofRepository.useOnce(proof.copy(jti = JwtId("b")), now.plusSeconds(1))
        _                           <- inMemoryUsedProofRepository.useOnce(proof.copy(jti = JwtId("c")), now.plusSeconds(3))
        _                           <- TestClock.setTime(now.plusSeconds(2))
        again                       <-
          inMemoryUsedProofRepository.useOnce(proof.copy(jti = JwtId("c")), now.plusSeconds(3))
        size <- inMemoryUsedProofRepository.size
      } yield assertTrue(!again, size == 1)
    }
  )

}
