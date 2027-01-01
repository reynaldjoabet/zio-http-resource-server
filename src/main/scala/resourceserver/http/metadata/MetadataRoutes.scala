package resourceserver.http.metadata

import java.net.URI

import zio.http.{handler, Body, Header, MediaType, Method, Path, Response, RoutePattern, Routes}
import zio.json.*

import resourceserver.http.ApiRoutes
import resourceserver.model.{HttpsUrl, Issuer, PublicUrl, ScopeToken}
import resourceserver.model.jose.SignatureAlgorithms
import resourceserver.model.metadata.{BearerMethod, ProtectedResourceMetadata, ResourceIdentifier}

/**
  * Says to clients where to get a token and what is asked of them (RFC 9728).
  */
final class MetadataRoutes(
    publicUrl: PublicUrl,
    issuer: Issuer,
    scopes: List[ScopeToken],
    dpopAlgorithms: SignatureAlgorithms
) {

  /**
    * The well-known part goes between the host and the path of the API (RFC 9728 section 3.1).
    */
  private val metadataPath: String = MetadataRoutes.metadataPath(publicUrl)

  val metadataUrl: HttpsUrl = MetadataRoutes.metadataUrl(publicUrl)

  private val metadataJson: String = ProtectedResourceMetadata(
    // The rule of PublicUrl is stricter
    resource = ResourceIdentifier.assume(publicUrl),
    authorizationServers = List(issuer),
    scopesSupported = scopes,
    bearerMethodsSupported = List(BearerMethod.Header),
    dpopSigningAlgValuesSupported = dpopAlgorithms,
    dpopBoundAccessTokensRequired = true
  ).toJson

  /**
    * Without a token, because clients read here where to get one.
    */
  val routes: ApiRoutes = ApiRoutes.public(
    Routes(
      RoutePattern(Method.GET, Path.decode(metadataPath)) -> handler(
        Response(body = Body.fromString(metadataJson))
          .addHeader(Header.ContentType(MediaType.application.json))
      )
    )
  )

}

object MetadataRoutes {

  private[metadata] def metadataPath(publicUrl: PublicUrl): String =
    s"/.well-known/oauth-protected-resource${Option(URI(publicUrl).getRawPath).getOrElse("")}"

  // An https URL with other characters of the same kind in its path
  def metadataUrl(publicUrl: PublicUrl): HttpsUrl =
    HttpsUrl.assume(URI(publicUrl).resolve(metadataPath(publicUrl)).toString)

}
