package resourceserver.model.metadata

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import resourceserver.model.*
import resourceserver.model.jose.JwsAlgorithm

// RFC 9728, OAuth 2.0 Protected Resource Metadata.

/**
  * What an API says about itself at `/.well-known/oauth-protected-resource` (section 2). The RFC
  * has more members, all optional; these are the ones that this API sends.
  *
  * @param resource
  *   the client must check that it is the one it asked for (section 3.3)
  */
final case class ProtectedResourceMetadata(
    resource: ResourceUri,
    authorizationServers: List[Issuer],
    scopesSupported: List[ScopeToken],
    bearerMethodsSupported: List[BearerMethod],
    dpopSigningAlgValuesSupported: List[JwsAlgorithm],
    dpopBoundAccessTokensRequired: Boolean
) derives CanEqual

object ProtectedResourceMetadata {
  given JsonValueCodec[ProtectedResourceMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
