package resourceserver.http.metadata

import java.net.URI

import zio.http.{handler, Body, Header, MediaType, Method, Path, Response, RoutePattern, Routes}

import resourceserver.model.{HttpsUrl, Issuer, JsonDocument, PublicUrl, ScopeToken}
import resourceserver.model.jose.JwsAlgorithm
import resourceserver.model.metadata.{BearerMethod, ProtectedResourceMetadata, ResourceUri}

/**
  * Says to clients where to get a token and what is asked of them (RFC 9728).
  */
final class MetadataRoutes(publicUrl: PublicUrl, issuer: Issuer, scopes: List[ScopeToken]) {

  /**
    * The well-known part goes between the host and the path of the API (RFC 9728 section 3.1).
    */
  private val metadataPath: String =
    s"/.well-known/oauth-protected-resource${Option(URI(publicUrl).getRawPath).getOrElse("")}"

  // An https URL with other characters of the same kind in its path
  val metadataUrl: HttpsUrl = HttpsUrl.assume(URI(publicUrl).resolve(metadataPath).toString)

  private val document: String = JsonDocument.write(
    ProtectedResourceMetadata(
      // The rule of PublicUrl is stricter
      resource = ResourceUri.assume(publicUrl),
      authorizationServers = List(issuer),
      scopesSupported = scopes,
      bearerMethodsSupported = List(BearerMethod.Header),
      dpopSigningAlgValuesSupported = JwsAlgorithm.Fapi2,
      dpopBoundAccessTokensRequired = true
    )
  )

  val routes: Routes[Any, Response] = Routes(
    RoutePattern(Method.GET, Path.decode(metadataPath)) -> handler(
      Response(body = Body.fromString(document))
        .addHeader(Header.ContentType(MediaType.application.json))
    )
  )

}
