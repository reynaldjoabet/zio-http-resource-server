package bench

import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeUnit.DAYS

import scala.compiletime.uninitialized

import zio.*

import org.openjdk.jmh.annotations.{Scope as BenchScope, *}
import resourceserver.config.dpop.DpopProofConfig
import resourceserver.model.{
  AccessRequirement,
  NonNegativeDuration,
  Scope as OAuthScope,
  ScopeToken
}
import resourceserver.model.dpop.DpopNonce
import resourceserver.model.introspection.IntrospectionResponse
import resourceserver.model.jose.JwkThumbprint
import resourceserver.model.token.AccessToken
import resourceserver.repository.dpop.UsedProofRepository
import resourceserver.service.dpop.{DpopNonceService, DpopProofVerifier}
import resourceserver.service.token.AccessTokenVerifier
import resourceserver.service.RequestVerifier
import resourceserver.testkit.TestCredentials

/**
  * What the checks of one request cost on one core, without HTTP, the database and the
  * authorization server. The tokens and proofs are signed with ES256.
  */
@State(BenchScope.Benchmark)
@BenchmarkMode(Array(Mode.AverageTime))
@OutputTimeUnit(TimeUnit.MICROSECONDS)
class RequestVerifierBench {

  private val runtime = Runtime.default

  private var token: AccessToken                 = uninitialized
  private var proof: String                      = uninitialized
  private var nonce: DpopNonce                   = uninitialized
  private var key: JwkThumbprint                 = uninitialized
  private var tokenVerifier: AccessTokenVerifier = uninitialized
  private var proofVerifier: DpopProofVerifier   = uninitialized
  private var requestVerifier: RequestVerifier   = uninitialized
  private val required                           = AccessRequirement(OAuthScope(ScopeToken("accounts:read")))

  @Setup(Level.Iteration)
  def setup(): Unit = {
    // New for each iteration, so that the nonce is never old
    val now             = java.time.Instant.now()
    val issuedAtSeconds = now.getEpochSecond
    nonce = TestCredentials.nonceFrom(now)
    val text = TestCredentials.token(claims =
      _ ++ Map("iat" -> issuedAtSeconds.toString, "exp" -> (issuedAtSeconds + 3600).toString)
    )
    token = TestCredentials.accessToken(text)
    proof = TestCredentials.proof(
      text,
      claims = _ ++ Map("iat" -> issuedAtSeconds.toString, "nonce" -> s"\"$nonce\"")
    )
    key = JwkThumbprint.assume(TestCredentials.thumbprint(TestCredentials.clientKey))
    tokenVerifier = run(
      AccessTokenVerifier.make(TestCredentials.config, TestCredentials.signingKeys)
    )
    // The same proof is sent again and again
    val alwaysFirst: UsedProofRepository = (_, _) => ZIO.succeed(true)
    proofVerifier = run(
      DpopProofVerifier.make(
        DpopProofConfig(maxAge = NonNegativeDuration(1, DAYS)),
        TestCredentials.nonceService,
        alwaysFirst
      )
    )
    requestVerifier = RequestVerifier(
      tokenVerifier,
      proofVerifier,
      (_, _) => ZIO.succeed(IntrospectionResponse(active = true))
    )
  }

  private def run[E, A](effect: IO[E, A]): A =
    Unsafe.unsafe(implicit unsafe =>
      runtime.unsafe
        .run(effect.mapError(error => IllegalStateException(error.toString)))
        .getOrThrow()
    )

  /**
    * All of it: the token, the proof, the nonce and the scope.
    */
  @Benchmark
  def wholeRequest(): Any =
    run(
      requestVerifier.verify(
        List(s"DPoP ${token.value}"),
        List(proof),
        TestCredentials.request,
        required
      )
    )

  // A new credential per request includes the digest computation even on a claims cache hit.
  @Benchmark
  def accessToken(): Any = run(tokenVerifier.verify(TestCredentials.accessToken(token.value)))

  @Benchmark
  def dpopProof(): Any =
    run(
      proofVerifier.verify(
        List(proof),
        TestCredentials.request,
        TestCredentials.accessToken(token.value),
        key
      )
    )

  @Benchmark
  def dpopNonce(): DpopNonceService.CheckResult =
    run(TestCredentials.nonceService.check(Some(nonce)))

  /**
    * What starting an effect costs here, which the others include.
    */
  @Benchmark
  def nothing(): Any = run(ZIO.unit)

}
