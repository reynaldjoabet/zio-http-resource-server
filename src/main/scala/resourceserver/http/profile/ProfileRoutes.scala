package resourceserver.http.profile

import zio.http.{handler, Body, Header, MediaType, Method, Request, Response, Routes}
import zio.json.*

import resourceserver.http.{ApiDefinition, ApiRoutes}
import resourceserver.http.middleware.AuthMiddleware
import resourceserver.model.{Scope, ScopeToken}
import resourceserver.model.profile.Profile
import resourceserver.model.token.AccessTokenClaims

/**
  * An example of a protected resource. Put your own in a folder next to this one, such as
  * `http/accounts`.
  */
final class ProfileRoutes(authMiddleware: AuthMiddleware) {

  val routes: ApiRoutes = authMiddleware.protect(ProfileRoutes.ReadScope)(
    Routes(
      Method.GET / "me" -> handler { (_: Request) =>
        zio.ZIO.serviceWith[AccessTokenClaims](accessTokenClaims =>
          Response(
            body = Body.fromString(
              Profile(
                accessTokenClaims.sub,
                accessTokenClaims.clientId,
                accessTokenClaims.scope
              ).toJson
            )
          ).addHeader(Header.ContentType(MediaType.application.json))
        )
      }
    )
  )

}

object ProfileRoutes {

  val ReadScopeToken: ScopeToken = ScopeToken("profile:read")
  val ReadScope: Scope           = Scope(ReadScopeToken)

  val api: ApiDefinition = ApiDefinition(List(ReadScopeToken), ProfileRoutes(_).routes)

}
