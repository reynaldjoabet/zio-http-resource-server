package resourceserver.model.token

import resourceserver.model.{Credential, CredentialCompanion}
import resourceserver.model.dpop.AccessTokenHash
import io.github.iltotore.iron.*

/**
  * An `access_token` (RFC 6749 appendix A.12).
  */
final class AccessToken private (value: String :| TokenText) extends Credential[TokenText](value) {
  // Token verification, the proof and introspection all need the same digest.
  private[resourceserver] lazy val digest: AccessTokenHash = AccessTokenHash.of(this)
}

object AccessToken extends CredentialCompanion[AccessToken, TokenText](new AccessToken(_))
