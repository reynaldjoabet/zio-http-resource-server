package resourceserver.model.token

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.{Base64UrlSha256, CompiledMatch, UnquotedAscii, VisibleAscii}

// The refined types of an access token, and after them its rules.

/**
  * The SHA-256 thumbprint of a client certificate, `x5t#S256` (RFC 8705 section 3.1).
  */
type CertificateThumbprint = CertificateThumbprint.T
object CertificateThumbprint extends RefinedSubtype[String, Base64UrlSha256] {
  given CanEqual[T, T] = CanEqual.derived
}

/**
  * An `acr`: the name of a way to log in, such as with a second factor. Several of them are sent
  * with spaces between them, in quotes (RFC 9470 section 3), so it has neither.
  */
type Acr = Acr.T
object Acr extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

// --- Rules ---

/**
  * An access token. Where the limit comes from is in `model/package.scala`.
  */
type TokenText = MaxLength[51200] & VisibleAscii

/**
  * `token68` of RFC 9110 section 11.2: how the token is written in `Authorization: DPoP` (RFC 9449
  * section 7.1).
  */
type HttpAuthToken68 =
  DescribedAs[CompiledMatch[
    "[A-Za-z0-9._~+/-]+=*"
  ], "Should be letters, digits, '-', '.', '_', '~', '+' or '/', then only '='"]
