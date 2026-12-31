package resourceserver.model.token

import zio.json.*

import io.github.iltotore.iron.zioJson.given
import resourceserver.model.*
import resourceserver.model.jose.JwkThumbprint

/**
  * A `cnf` (RFC 7800 section 3.1): the key the holder of a token must prove to have.
  *
  * @param jkt
  *   the DPoP key (RFC 9449 section 6.1)
  * @param x5tS256
  *   the client certificate (RFC 8705 section 3.1)
  */
final case class Confirmation(
    jkt: Option[JwkThumbprint] = None,
    @jsonField("x5t#S256") x5tS256: Option[CertificateThumbprint] = None
) derives CanEqual,
      JsonCodec {

  /**
    * What the holder has to prove, for a `match` that cannot forget a case. Reading a `cnf` skips
    * the members that are not named here (RFC 7800 section 3.1), so one can have no `jkt` and no
    * `x5t#S256` and still not belong to a bearer token. Only a token without any `cnf` names no
    * key.
    */
  def senderConstraint: SenderConstraint = (jkt, x5tS256) match {
    case (Some(keyThumbprint), Some(certificateThumbprint)) =>
      SenderConstraint.DpopAndCertificate(keyThumbprint, certificateThumbprint)
    case (Some(keyThumbprint), None)         => SenderConstraint.Dpop(keyThumbprint)
    case (None, Some(certificateThumbprint)) => SenderConstraint.Certificate(certificateThumbprint)
    case (None, None)                        => SenderConstraint.Other
  }

}
