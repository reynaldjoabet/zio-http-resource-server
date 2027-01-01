package resourceserver.model.jose

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.*

// What access tokens, DPoP proofs and client assertions have in common, because all three are signed JWTs.

/**
  * How a token or proof is signed: `alg` (RFC 7518 section 3.1). A header can name any algorithm,
  * so any name can be read. Only those with a constant may be used: see
  * [[JwsAlgorithm.isAllowedByFapi2]].
  */
type JwsAlgorithm = JwsAlgorithm.T
object JwsAlgorithm extends RefinedSubtype[String, MinLength[1]] {

  given CanEqual[T, T] = CanEqual.derived

  // RFC 7518 section 3.1. The one to use: NIST has deprecated the others, which use 256-bit curves.
  // None of them withstands a quantum computer. See docs/message-authentication.md.
  val PS256: JwsAlgorithm = JwsAlgorithm("PS256")
  // RFC 7518 section 3.1
  val ES256: JwsAlgorithm = JwsAlgorithm("ES256")
  // RFC 9864
  val Ed25519: JwsAlgorithm = JwsAlgorithm("Ed25519")
  // RFC 8037, now deprecated in favour of Ed25519
  val EdDSA: JwsAlgorithm = JwsAlgorithm("EdDSA")

  /**
    * Those that the FAPI 2.0 Security Profile allows: see [[isAllowedByFapi2]]. Allowed does not
    * mean recommended: prefer PS256. ML-DSA (RFC 9964) is not allowed yet.
    */
  val Fapi2Algorithms: List[JwsAlgorithm] = List(ES256, PS256, Ed25519, EdDSA)

  extension (algorithm: JwsAlgorithm) {

    /**
      * Whether the FAPI 2.0 Security Profile allows it for JWTs (section 5.4.1): `PS256`, `ES256`,
      * and `EdDSA` with an Ed25519 key. The name `EdDSA` does not say which curve the key has, so
      * check that as well. `Ed25519` is the newer name of the same algorithm (RFC 9864), which a
      * note in that section allows once it is registered.
      *
      * Take the algorithm to check a token with from the key or your own settings, not from the
      * token.
      */
    def isAllowedByFapi2: Boolean = Fapi2Algorithms.contains(algorithm)
  }

}

// RFC 7519, JSON Web Token (JWT), and RFC 7515, JSON Web Signature (JWS). The hash at the end is that of RFC 7638.

/**
  * A `jti`, which names one token (RFC 7519 section 4.1.7): any string, case-sensitive. The lengths
  * are our own rule: an empty one names nothing, and 255 is what Keycloak can store of a revoked
  * token.
  */
type JwtId = JwtId.T
object JwtId extends RefinedSubtype[String, MinLength[1] & MaxLength[255]] {
  given CanEqual[T, T] = CanEqual.derived
}

/**
  * A `sub` (RFC 7519 section 4.1.2), unique for one issuer. Case-sensitive.
  */
type Subject = Subject.T
object Subject extends RefinedSubtype[String, StringOrUri] {
  given CanEqual[T, T] = CanEqual.derived
}

/**
  * One recipient in an `aud` (RFC 7519 section 4.1.3). Case-sensitive.
  */
type AudienceMember = AudienceMember.T
object AudienceMember extends RefinedSubtype[String, StringOrUri] {
  given CanEqual[T, T] = CanEqual.derived
}

/**
  * A `typ` in the header of a JWT (RFC 7515 section 4.1.9): the media type of the token, which says
  * what kind it is. Compare with [[JwtType.sameAs]]: `at+jwt` and `application/at+jwt` are the same
  * type.
  */
type JwtType = JwtType.T
object JwtType extends RefinedSubtype[String, MinLength[1]] {

  given CanEqual[T, T] = CanEqual.derived

  // RFC 9068 section 2.1
  val AccessToken: JwtType = JwtType("at+jwt")
  // RFC 9449 section 4.2
  val DpopProof: JwtType = JwtType("dpop+jwt")
  // RFC 10070
  val ClientAuthentication: JwtType = JwtType("client-authentication+jwt")

  extension (jwtType: JwtType) {

    /**
      * Whether both are the same type. A type without a `/` means the one that starts with
      * `application/`, and upper and lower case do not matter (RFC 7515 section 4.1.9).
      */
    def sameAs(otherJwtType: JwtType): Boolean =
      mediaType(jwtType).equalsIgnoreCase(mediaType(otherJwtType))

  }

  private def mediaType(jwtType: JwtType): String =
    if (jwtType.contains("/")) jwtType else s"application/$jwtType"

}

/**
  * The SHA-256 thumbprint of a public key (RFC 7638), as in `jkt` and `dpop_jkt` (RFC 9449 sections
  * 6.1 and 10).
  */
type JwkThumbprint = JwkThumbprint.T
object JwkThumbprint extends RefinedSubtype[String, Base64UrlSha256] {

  given CanEqual[T, T] = CanEqual.derived

}

// --- Rules ---

/**
  * `StringOrURI` of RFC 7519 section 2: any text, but a URI if it contains a `:`. Refusing the
  * empty one is our own rule.
  */
type StringOrUri =
  DescribedAs[
    CompiledMatch[
      "[^:]+|(?i)[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++"
    ],
    "Should not be empty, and should be a URI if it contains ':'"
  ]
