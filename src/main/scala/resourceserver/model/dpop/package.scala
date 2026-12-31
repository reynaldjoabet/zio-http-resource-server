package resourceserver.model.dpop

import java.nio.charset.StandardCharsets.US_ASCII
import java.security.MessageDigest
import java.util.Base64

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.*
import resourceserver.model.token.AccessToken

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
  * What is remembered about a token is found by it too, so that the token itself is not kept.
  */
type AccessTokenHash = AccessTokenHash.T
object AccessTokenHash extends RefinedSubtype[String, Base64UrlSha256] {

  given CanEqual[T, T] = CanEqual.derived

  // Base64url text without padding of 32 bytes, which is the rule of the type
  def of(accessToken: AccessToken): AccessTokenHash =
    assume(
      Base64.getUrlEncoder.withoutPadding.encodeToString(
        MessageDigest.getInstance("SHA-256").digest(accessToken.value.getBytes(US_ASCII))
      )
    )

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
  * An `htu`: the URL of the request (RFC 9449 section 4.2). A query or fragment is allowed and
  * ignored when comparing (section 4.3).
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
  * An http or https URL with a host. A query or fragment is permitted and ignored during DPoP `htu`
  * comparison (RFC 9449 section 4.3).
  */
type HttpTargetText =
  DescribedAs[
    CompiledMatch[
      "(?i)https?://(?![/:@])(?:[a-z0-9._~:/@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++(?:[?#](?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})*+)?"
    ],
    "Should be an http or https URL with a host"
  ]
