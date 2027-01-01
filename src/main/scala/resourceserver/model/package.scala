package resourceserver.model

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

// The refined types that several topics use, by specification, and after them the rules that several types are made of.
// What only one topic uses is in the package of that topic, such as `model/dpop`.

// RFC 6749, The OAuth 2.0 Authorization Framework. Its appendix A gives the characters of each value.

/**
  * A `client_id` (RFC 6749 appendix A.1). The RFC allows an empty one; refusing it is our own rule.
  */
type ClientId = ClientId.T
object ClientId extends RefinedSubtype[String, MaxLength[255] & VisibleAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

// The items of a `scope`. OAuthScope is in OAuthScope.scala.

/**
  * One scope, a `scope-token` (RFC 6749 section 3.3).
  */
type ScopeToken = ScopeToken.T
object ScopeToken extends RefinedSubtype[String, UnquotedAscii] {

  given CanEqual[T, T] = CanEqual.derived
}

// RFC 9110, HTTP Semantics.

/**
  * The name of a scheme of HTTP authentication (RFC 9110 section 11.1).
  */
type AuthScheme = AuthScheme.T
object AuthScheme extends RefinedSubtype[String, HttpToken] {

  given CanEqual[T, T] = CanEqual.derived

  /**
    * RFC 6750 section 3.
    */
  val Bearer: AuthScheme = AuthScheme("Bearer")

  /**
    * RFC 9449 section 7.1.
    */
  val DPoP: AuthScheme = AuthScheme("DPoP")

  extension (scheme: AuthScheme) {

    /**
      * Whether both are the same scheme. Upper and lower case do not matter (RFC 9110 section
      * 11.1).
      */
    def sameAs(otherAuthScheme: AuthScheme): Boolean = scheme.equalsIgnoreCase(otherAuthScheme)
  }

}

// RFC 8414 section 2 and RFC 9207.

/**
  * The issuer identifier of an authorization server: an https URL without query or fragment.
  * Compared as text, character by character (RFC 9207 section 2.4), so it is kept as it was
  * written.
  */
type Issuer = Issuer.T
object Issuer extends RefinedSubtype[String, HttpsTextWithoutQuery] {
  given CanEqual[T, T] = CanEqual.derived
}

// The URL that several specifications use.

/**
  * An https URL with a host and no fragment, such as an endpoint or a `jwks_uri`.
  */
type HttpsUrl = HttpsUrl.T
object HttpsUrl extends RefinedSubtype[String, HttpsText] {
  given CanEqual[T, T] = CanEqual.derived
}

// --- Rules ---

// With the names the RFCs give them where there is one.

// The specifications give most values no longest length. The limits here are our own rule, taken from the defaults of
// Keycloak (commit ce60841) and Duende IdentityServer (commit b40bb61). Where both have one, it is the larger. A type
// without a limit has none in either, or only one that values of other servers can exceed.
//
// - 255: Keycloak's columns for a client id and the id of a revoked token
// - 4000: Keycloak's other request parameters, and Duende's DPoP proof
// - 51200: Duende's JWT. Keycloak has 20000 for tokens in a request

/**
  * `1*VSCHAR` of RFC 6749 appendix A: printable ASCII and spaces.
  */
type VisibleAscii =
  DescribedAs[CompiledMatch["[\\x20-\\x7E]+"], "Should be printable ASCII, and not empty"]

/**
  * `1*NQCHAR` of RFC 6749 appendix A.
  */
type UnquotedAscii =
  DescribedAs[
    CompiledMatch["[\\x21\\x23-\\x5B\\x5D-\\x7E]+"],
    "Should be printable ASCII without spaces, quotes or backslashes, and not empty"
  ]

/**
  * An absolute URI without a fragment: `absolute-URI` of RFC 3986 section 4.3. It checks the
  * characters, and that an http or https URI has a host (RFC 9110 section 4.2), but not where in
  * the URI each character is. Nothing after the scheme, as in `a:`, is refused: that is our own
  * rule.
  */
type AbsoluteUri =
  DescribedAs[
    CompiledMatch[
      "(?i)(?!https?:(?!//[^/?@:]))[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++"
    ],
    "Should be an absolute URI without a fragment"
  ]

/**
  * An https URL with a host and no fragment. It checks the characters, not where in the URL each
  * one is.
  */
type HttpsText =
  DescribedAs[
    CompiledMatch["(?i)https://(?![/?:@])(?:[a-z0-9._~:/?@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++"],
    "Should be an https URL with a host and no fragment"
  ]

/**
  * An https URL with a host, and no query or fragment.
  */
type HttpsTextWithoutQuery =
  DescribedAs[
    CompiledMatch["(?i)https://(?![/:@])(?:[a-z0-9._~:/@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++"],
    "Should be an https URL with a host and no query or fragment"
  ]

/**
  * A SHA-256 hash, 32 bytes, as base64url text without padding (RFC 7515 section 2).
  */
type Base64UrlSha256 =
  DescribedAs[CompiledMatch[
    "[A-Za-z0-9_-]{43}"
  ], "Should be a SHA-256 hash in base64url: 43 characters"]

/**
  * A signed JWT in compact form (RFC 7515 section 7.1): three base64url parts. The signature is
  * empty with the algorithm `none`, and such a JWT is refused.
  */
type CompactJws =
  DescribedAs[CompiledMatch[
    "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"
  ], "Should be a signed JWT in compact form"]

/**
  * A `token` of RFC 9110 section 5.6.2.
  */
type HttpToken =
  DescribedAs[CompiledMatch[
    "[A-Za-z0-9!#$%&'*+.^_`|~-]+"
  ], "Should be letters, digits or !#$%&'*+-.^_`|~, and not empty"]
