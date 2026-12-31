package resourceserver.repository.keys

import zio.IO

import resourceserver.model.error.AuthError
import com.nimbusds.jose.jwk.JWK

/**
  * The public keys that the authorization server signs access tokens with.
  */
trait SigningKeyRepository {

  /**
    * The keys with this `kid`, or all of them for a token that names none. There can be several
    * with the same one (FAPI 2.0 section 5.4.3). Fails when the keys cannot be read, which is not
    * the same as having none.
    */
  def find(keyId: Option[String]): IO[AuthError.DependencyUnavailable, List[JWK]]
}
