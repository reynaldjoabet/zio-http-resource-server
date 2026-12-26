package resourceserver.model.token

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.{CompiledMatch, Sha256Text, VisibleAscii}

// The refined types of an access token, and after them its rules.

/**
  * The SHA-256 thumbprint of a client certificate, `x5t#S256` (RFC 8705 section 3.1).
  */
type CertificateThumbprint = CertificateThumbprint.T
object CertificateThumbprint extends RefinedSubtype[String, Sha256Text] {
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
type Token68 =
  DescribedAs[CompiledMatch[
    "[A-Za-z0-9._~+/-]+=*"
  ], "Should be letters, digits, '-', '.', '_', '~', '+' or '/', then only '='"]
