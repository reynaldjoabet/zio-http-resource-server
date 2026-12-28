package bench

import java.util.concurrent.TimeUnit

import org.openjdk.jmh.annotations.*
import resourceserver.model.dpop.DpopProofClaims
import resourceserver.model.jose.SignedMessage
import resourceserver.model.token.AccessTokenClaims
import resourceserver.testkit.TestCredentials

/**
  * The parts of checking one signed JWT.
  */
@State(Scope.Benchmark)
@BenchmarkMode(Array(Mode.AverageTime))
@OutputTimeUnit(TimeUnit.MICROSECONDS)
class SignedMessageBench {

  private def read(text: String) = SignedMessage.read(text).getOrElse(sys.error("Not a JWT"))

  private val token       = TestCredentials.token()
  private val proof       = TestCredentials.proof(token)
  private val readToken   = read(token)
  private val readProof   = read(proof)
  private val key         = TestCredentials.serverKey.toPublicJWK
  private val embeddedKey = readProof.embeddedKey.getOrElse(sys.error("No key"))

  @Benchmark
  def parseToken(): Any = read(token)

  /**
    * Also reads the key in it.
    */
  @Benchmark
  def parseProof(): Any = read(proof)

  @Benchmark
  def tokenSignature(): Boolean = readToken.isSignedBy(key)

  @Benchmark
  def proofSignature(): Boolean = readProof.isSignedBy(embeddedKey)

  @Benchmark
  def tokenClaims(): Any = readToken.claims[AccessTokenClaims]

  @Benchmark
  def proofClaims(): Any = readProof.claims[DpopProofClaims]

  @Benchmark
  def keyThumbprint(): Any = embeddedKey.computeThumbprint("SHA-256")

}
