package resourceserver.model.introspection

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.{AbsoluteUri, CompactJws, UnquotedAscii}
import resourceserver.model.jose.StringOrUri

// How this API proves who it is, and what it asks: the refined types, and after them their rule.

/**
  * A `client_assertion_type`: an absolute URI (RFC 7521 section 4.2).
  */
type ClientAssertionType = ClientAssertionType.T
object ClientAssertionType extends RefinedSubtype[String, AbsoluteUri] {

  given CanEqual[T, T] = CanEqual.derived

  // RFC 7523 section 2.2
  val JwtBearer: ClientAssertionType =
    ClientAssertionType("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")

}

/**
  * An `iss` (RFC 7519 section 4.1.1). Not always an authorization server: in a client assertion it
  * is the client id. For an authorization server, see [[resourceserver.model.Issuer]].
  */
type TokenIssuer = TokenIssuer.T
object TokenIssuer extends RefinedSubtype[String, StringOrUri] {
  given CanEqual[T, T] = CanEqual.derived
}

/**
  * A `token_type_hint` (RFC 7009 section 2.1), which introspection uses as well. A server may
  * ignore it. IANA keeps the list.
  */
type TokenTypeHint = TokenTypeHint.T
object TokenTypeHint extends RefinedSubtype[String, UnquotedAscii] {

  given CanEqual[T, T] = CanEqual.derived

  val AccessToken: TokenTypeHint = TokenTypeHint("access_token")

}

// --- Rules ---

/**
  * A client assertion. Where the limit comes from is in `model/package.scala`.
  */
type JwtText = MaxLength[51200] & CompactJws
