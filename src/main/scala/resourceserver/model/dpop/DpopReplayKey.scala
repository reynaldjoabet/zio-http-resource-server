package resourceserver.model.dpop

import resourceserver.model.jose.{JwkThumbprint, JwtId}

/**
  * Names one proof. The key is part of it, so that a client cannot use up the `jti` of another.
  */
final case class DpopReplayKey(jkt: JwkThumbprint, jti: JwtId) derives CanEqual
