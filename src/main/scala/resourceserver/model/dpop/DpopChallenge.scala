package resourceserver.model.dpop

import resourceserver.model.*
import resourceserver.model.error.*
import resourceserver.model.jose.JwsAlgorithm

/**
  * The `WWW-Authenticate` header with which an API says why it refuses a request and what it needs
  * (RFC 9449 section 7.1). It always names the algorithms that a proof can be signed with.
  *
  * @param scope
  *   what the token needs (RFC 6750 section 3)
  * @param error
  *   why the request was refused. If it had no token, there should be none (RFC 6750 section 3.1).
  *   With [[resourceserver.model.error.ErrorCode.UseDpopNonce]], the answer has a `DPoP-Nonce`
  *   header as well
  * @param resourceMetadata
  *   where the [[resourceserver.model.metadata.ProtectedResourceMetadata]] of the API is (RFC 9728
  *   section 5.1)
  */
final case class DpopChallenge(
    scope: Option[Scope] = None,
    error: Option[ErrorCode] = None,
    resourceMetadata: Option[HttpsUrl] = None
) derives CanEqual {

  /**
    * The value of the header. The rules of the types allow no quote, backslash or line break, so
    * nothing has to be escaped.
    */
  def render: String =
    List(
      scope.map(value => "scope" -> value.render),
      error.map(value => "error" -> (value: String)),
      resourceMetadata.map(value => "resource_metadata" -> (value: String)),
      Some("algs" -> JwsAlgorithm.Fapi2.mkString(" "))
    ).flatten
      .map((name, value) => s"$name=\"$value\"")
      .mkString(s"${AuthScheme.DPoP} ", ", ", "")

}
