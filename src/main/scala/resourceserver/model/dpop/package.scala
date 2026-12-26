package resourceserver.model.dpop

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.*

// RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP). `jkt` is a [[resourceserver.model.jose.JwkThumbprint]].

/**
  * The nonce a server asks to have in the next proof, in the `DPoP-Nonce` header (RFC 9449 section
  * 8.1).
  */
type DpopNonce = DpopNonce.T
object DpopNonce extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/**
  * An `ath`: the SHA-256 hash of the access token sent along with the proof (RFC 9449 section 4.2).
  */
type AccessTokenHash = AccessTokenHash.T
object AccessTokenHash extends RefinedSubtype[String, Sha256Text] {
  given CanEqual[T, T] = CanEqual.derived
}

/**
  * An `htm`: the method of the request (RFC 9449 section 4.2), a `token` of RFC 9110 section 5.6.2.
  * Case-sensitive. Methods can be registered, so any well-formed name is accepted.
  */
type HttpMethod = HttpMethod.T
object HttpMethod
    extends RefinedSubtype[String, DescribedAs[CompiledMatch[
      "[A-Za-z0-9!#$%&'*+.^_`|~-]+"
    ], "Should be an HTTP method"]] {

  given CanEqual[T, T] = CanEqual.derived
}

/**
  * An `htu`: the URL of the request without query and fragment (RFC 9449 section 4.2).
  */
type HttpTargetUri = HttpTargetUri.T
object HttpTargetUri extends RefinedSubtype[String, HttpTargetText] {
  given CanEqual[T, T] = CanEqual.derived
}

// --- Rules ---

/**
  * A DPoP proof. Where the limit comes from is in `model/package.scala`.
  */
type ProofText = MaxLength[4000] & CompactJws

/**
  * An http or https URL with a host, and no query or fragment.
  */
type HttpTargetText =
  DescribedAs[
    CompiledMatch["(?i)https?://(?![/:@])(?:[a-z0-9._~:/@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++"],
    "Should be an http or https URL with a host and no query or fragment"
  ]
