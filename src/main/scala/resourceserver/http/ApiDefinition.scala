package resourceserver.http

import resourceserver.http.middleware.AuthMiddleware
import resourceserver.model.token.TokenClaimsPolicy
import resourceserver.model.ScopeToken

/**
  * What an application adds to the server.
  *
  * @param scopes
  *   optional extra or explicitly ordered scopes for RFC 9728 metadata. Any scopes declared via
  *   [[AuthMiddleware.protect]] are included automatically so metadata cannot drift from routes
  * @param routes
  *   the routes, protected with the given middleware
  * @param largeBodies
  *   the requests that may have a body of more than 64 KB. None when no route needs it
  * @param tokenClaimsPolicy
  *   whether to accept `authorization_details` or `act` claims (both refused by default)
  */
final case class ApiDefinition(
    scopes: List[ScopeToken],
    routes: AuthMiddleware => ApiRoutes,
    largeBodies: Option[LargeBodyPolicy] = None,
    tokenClaimsPolicy: TokenClaimsPolicy = TokenClaimsPolicy.Strict
) {

  private[resourceserver] def resolvedScopes(declaredScopes: Set[ScopeToken]): List[ScopeToken] = {
    val missing = declaredScopes.filterNot(scopes.contains).toList.sorted[String]
    scopes.distinct ++ missing
  }

}

object ApiDefinition {

  /**
    * Builds an [[ApiDefinition]] whose `scopes_supported` metadata is derived automatically from
    * every [[AuthMiddleware.protect]] call in `routes`.
    */
  def apply(routes: AuthMiddleware => ApiRoutes): ApiDefinition =
    ApiDefinition(Nil, routes)

  /**
    * Builds an [[ApiDefinition]] with auto-derived scopes and optional large-body or claims policy
    * settings.
    */
  def of(
      routes: AuthMiddleware => ApiRoutes,
      largeBodies: Option[LargeBodyPolicy] = None,
      tokenClaimsPolicy: TokenClaimsPolicy = TokenClaimsPolicy.Strict
  ): ApiDefinition =
    ApiDefinition(Nil, routes, largeBodies, tokenClaimsPolicy)

}
