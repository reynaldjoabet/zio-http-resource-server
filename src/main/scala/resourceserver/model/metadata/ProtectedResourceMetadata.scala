package resourceserver.model.metadata

import zio.json.{jsonMemberNames, JsonCodec, SnakeCase}

import io.github.iltotore.iron.zioJson.given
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
@jsonMemberNames(SnakeCase)
final case class ProtectedResourceMetadata(
    resource: ResourceIdentifier,
    authorizationServers: List[Issuer],
    scopesSupported: List[ScopeToken],
    bearerMethodsSupported: List[BearerMethod],
    dpopSigningAlgValuesSupported: List[JwsAlgorithm],
    dpopBoundAccessTokensRequired: Boolean
) derives CanEqual,
      JsonCodec
