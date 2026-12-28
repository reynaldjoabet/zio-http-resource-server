package resourceserver.config.database

import zio.Config

import resourceserver.config.SettingReader
import resourceserver.model.database.{
  DatabaseHost,
  DatabaseName,
  DatabaseTls,
  DatabaseUser,
  PoolSize
}
import resourceserver.model.Port

/**
  * @param password
  *   has no default
  * @param poolSize
  *   the connections of one server. A starting value and not measured: for all servers together, 2
  *   to 4 for each CPU of the database
  */
final case class DatabaseConfig(
    host: DatabaseHost,
    port: Port,
    name: DatabaseName,
    user: DatabaseUser,
    password: Config.Secret,
    tls: DatabaseTls = DatabaseTls.Verified,
    poolSize: PoolSize = PoolSize(8)
)

object DatabaseConfig {

  val config: Config[DatabaseConfig] =
    (SettingReader.text("DATABASE_HOST")(DatabaseHost.either) ++
      SettingReader.number("DATABASE_PORT")(Port.either).withDefault(Port(5432)) ++
      SettingReader.text("DATABASE_NAME")(DatabaseName.either) ++
      SettingReader.text("DATABASE_USER")(DatabaseUser.either) ++
      SettingReader.secret("DATABASE_PASSWORD")(text =>
        Either.cond(text.nonEmpty, Config.Secret(text), "Should not be empty")
      ) ++
      SettingReader
        .oneOf("DATABASE_TLS")(
          "verified" -> DatabaseTls.Verified,
          "disabled" -> DatabaseTls.Disabled
        )
        .withDefault(DatabaseTls.Verified) ++
      SettingReader.number("DATABASE_POOL_SIZE")(PoolSize.either).withDefault(PoolSize(8)))
      .map(DatabaseConfig.apply)

}
