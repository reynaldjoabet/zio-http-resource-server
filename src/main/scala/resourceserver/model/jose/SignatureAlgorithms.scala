package resourceserver.model.jose

import com.nimbusds.jose.jwk.{ECKey, JWK, OctetKeyPair, RSAKey}
import io.github.iltotore.iron.*

/**
  * The algorithms that the server accepts, for access tokens or for DPoP proofs. At least one, and
  * only those that the FAPI 2.0 Security Profile allows. In the order in which clients are told.
  */
type SignatureAlgorithms = SignatureAlgorithms.T
object SignatureAlgorithms extends RefinedSubtype[List[JwsAlgorithm], AllowedByFapi2] {

  /**
    * All that the profile allows, for a server without a setting of its own. Once the authorization
    * server and the clients use PS256, accept only that.
    */
  val Fapi2: SignatureAlgorithms = assume(JwsAlgorithm.Fapi2Algorithms)

  /**
    * Of a setting: one or more names with commas between them.
    */
  def parse(text: String): Either[String, SignatureAlgorithms] =
    text
      .split(",", -1)
      .toList
      .map(name => JwsAlgorithm.option(name.trim))
      .foldRight(Option(List.empty[JwsAlgorithm])) { (algorithm, others) =>
        algorithm.zip(others).map(_ :: _)
      }
      .flatMap(algorithms => option(algorithms.distinct))
      .toRight(AllowedByFapi2.Message)

  extension (algorithms: SignatureAlgorithms) {

    /**
      * Whether one of them uses a key of this kind.
      */
    def canUse(key: JWK): Boolean = key match {
      case _: RSAKey       => algorithms.contains(JwsAlgorithm.PS256)
      case _: ECKey        => algorithms.contains(JwsAlgorithm.ES256)
      case _: OctetKeyPair =>
        algorithms.contains(JwsAlgorithm.Ed25519) || algorithms.contains(JwsAlgorithm.EdDSA)
      case _ => false
    }

  }

}
