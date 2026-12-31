package resourceserver.config.database

import java.util.concurrent.TimeUnit.SECONDS

import zio.Config

import resourceserver.config.SettingReader
import resourceserver.model.{NonNegativeDuration, Port}
import resourceserver.model.database.{
  DatabaseHost,
  DatabaseName,
  DatabaseTls,
  DatabaseUser,
  PoolSize
}

/**
  * @param password
  *   has no default
  * @param poolSize
  *   the connections of one server. A starting value and not measured: for all servers together, 2
  *   to 4 for each CPU of the database
  * @param callTimeout
  *   for one call. It is no setting of a deployment: only tests change it, whose computer can be
  *   much slower. Less than the 10 seconds that a whole request may take
  */
final case class DatabaseConfig(
    host: DatabaseHost,
    port: Port,
    name: DatabaseName,
    user: DatabaseUser,
    password: Config.Secret,
    tls: DatabaseTls = DatabaseTls.Verified,
    poolSize: PoolSize = PoolSize(8),
    callTimeout: NonNegativeDuration = NonNegativeDuration(2, SECONDS)
) {
  // PostgreSQL receives integer milliseconds. Zero disables the statement and lock timeouts.
  require(callTimeout.toMillis >= 1L, "Database call timeout must be at least one millisecond")
}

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
      .map(DatabaseConfig(_, _, _, _, _, _, _))

}
