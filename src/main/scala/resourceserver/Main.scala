package resourceserver

import zio.*

import resourceserver.config.ServerConfig
import resourceserver.http.profile.ProfileRoutes
import resourceserver.http.ApiDefinition
import resourceserver.infra.PostgresDatabase

/**
  * The smallest application: only `GET /me`. An application that uses this project as a library has
  * its own.
  */
object Main extends ResourceServerApp[ServerConfig](ServerConfig.config, identity) {

  def api(
      serverConfig: ServerConfig,
      database: Option[PostgresDatabase]
  ): ZIO[Scope, Throwable, ApiDefinition] = ZIO.succeed(ProfileRoutes.api)

}
