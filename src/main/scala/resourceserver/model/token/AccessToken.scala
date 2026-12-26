package resourceserver.model.token

import resourceserver.model.{Credential, CredentialCompanion}
import io.github.iltotore.iron.*

/**
  * An `access_token` (RFC 6749 appendix A.12).
  */
final class AccessToken private (value: String :| TokenText) extends Credential[TokenText](value)
object AccessToken                                           extends CredentialCompanion[AccessToken, TokenText](new AccessToken(_))
