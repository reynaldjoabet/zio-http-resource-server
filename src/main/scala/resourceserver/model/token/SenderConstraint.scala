package resourceserver.model.token

import resourceserver.model.jose.JwkThumbprint

/**
  * The key or certificate a token is tied to, so that a stolen copy is useless without it. Whoever
  * sends the token has to prove to have it: see [[Confirmation.senderConstraint]].
  */
enum SenderConstraint derives CanEqual {

  /**
    * A DPoP proof signed with this key (RFC 9449 section 6.1).
    */
  case Dpop(keyThumbprint: JwkThumbprint)

  /**
    * A TLS connection with this client certificate (RFC 8705 section 3.1).
    */
  case Certificate(certificateThumbprint: CertificateThumbprint)

  /**
    * The token names both. Refused here, because the certificate is not checked.
    */
  case DpopAndCertificate(
      keyThumbprint: JwkThumbprint,
      certificateThumbprint: CertificateThumbprint
  )

  /**
    * Neither: the `cnf` is empty, or names the key in another way, such as with `jwk` or `kid`. It
    * is not a bearer token, so it is refused, because the key cannot be checked. That is our own
    * rule.
    */
  case Other

}
