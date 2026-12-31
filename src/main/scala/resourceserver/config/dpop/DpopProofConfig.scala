package resourceserver.config.dpop

import java.util.concurrent.TimeUnit.SECONDS

import resourceserver.model.NonNegativeDuration

/**
  * @param maxAge
  *   how old a proof may be. A client makes a new one for each request, so this only has to cover
  *   the time on the way and a clock that is behind
  * @param clockSkew
  *   how far in the future a proof may have been made, for a clock that is ahead
  */
final case class DpopProofConfig(
    maxAge: NonNegativeDuration = NonNegativeDuration(60, SECONDS),
    clockSkew: NonNegativeDuration = NonNegativeDuration(10, SECONDS)
)
