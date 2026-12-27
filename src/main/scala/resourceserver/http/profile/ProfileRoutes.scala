package resourceserver.http.profile

import zio.http.{handler, Body, Header, MediaType, Method, Request, Response, Routes}
import zio.json.*

import resourceserver.http.middleware.AuthMiddleware
import resourceserver.model.{Scope, ScopeToken}
import resourceserver.model.profile.Profile
import resourceserver.model.token.AccessTokenClaims

/**
  * An example of a protected resource. Put your own in a folder next to this one, such as
  * `http/accounts`.
  */
final class ProfileRoutes(authMiddleware: AuthMiddleware) {

  val routes: Routes[Any, Response] = Routes(
    Method.GET / "me" -> handler { (_: Request) =>
      zio.ZIO.serviceWith[AccessTokenClaims](claims =>
        Response(
          body = Body.fromString(
            Profile(claims.sub, claims.clientId, claims.scope).toJson
          )
        ).addHeader(Header.ContentType(MediaType.application.json))
      )
    }
  ) @@ authMiddleware.requires(ProfileRoutes.ReadScope)

}

object ProfileRoutes {

  val ReadScopeToken: ScopeToken = ScopeToken("profile:read")
  val ReadScope: Scope           = Scope(ReadScopeToken)

}
