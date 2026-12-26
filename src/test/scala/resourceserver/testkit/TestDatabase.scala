package resourceserver.testkit

import java.nio.charset.StandardCharsets.UTF_8
import java.util.concurrent.atomic.AtomicInteger
import java.util.UUID

import scala.util.Using

import zio.{Config, Scope, UIO, URIO, ZIO}

import resourceserver.config.database.*
import resourceserver.model.*
import resourceserver.model.database.*
import org.postgresql.ds.PGSimpleDataSource
import org.testcontainers.postgresql.PostgreSQLContainer
import org.testcontainers.utility.DockerImageName

/**
  * An empty database for one test, with the tables of the migrations, on a PostgreSQL that this JVM
  * starts once, in Docker.
  */
final class TestDatabase private (val config: DatabaseConfig) {

  def execute(sql: String): UIO[Unit] =
    ZIO.succeedBlocking(TestDatabase.execute(config.name, sql))

  /**
    * The number in the first column of the first row.
    */
  def number(sql: String): UIO[Long] = ZIO.succeedBlocking(
    Using.resource(TestDatabase.source(config.name).getConnection) { connection =>
      Using.resource(connection.createStatement()) { statement =>
        val rows = statement.executeQuery(sql)
        val _    = rows.next()
        rows.getLong(1)
      }
    }
  )

}

object TestDatabase {

  private val User     = "postgres"
  private val Password = UUID.randomUUID.toString // Docker opens the port to the local network
  private val Template = "template_with_tables"
  private val count    = AtomicInteger()

  // By tag and digest, so that it does not change by itself. Nothing proposes updates: do it with the version that
  // production uses
  private val Image =
    "postgres:19.0-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8"

  // Testcontainers removes it when this JVM ends, also after a crash
  private lazy val server: PostgreSQLContainer = {
    val container = PostgreSQLContainer(
      DockerImageName.parse(Image).asCompatibleSubstituteFor("postgres")
    ).withUsername(User).withDatabaseName(User).withPassword(Password)
    // Without fsync, which only protects against a crash. Many tests connect at the same time
    container.setCommand("postgres", "-c", "fsync=off", "-c", "max_connections=300")
    container.start()
    container
  }

  // Copying a finished database is much faster than running the migrations for each test
  private lazy val template: String = {
    val migration =
      Using.resource(getClass.getResourceAsStream("/db/migration/V1__used_proofs.sql"))(in =>
        String(in.readAllBytes(), UTF_8)
      )
    execute(User, s"CREATE DATABASE $Template")
    execute(Template, migration)
    // A database with a connection cannot be copied, so nobody may connect to this one any more
    execute(User, s"ALTER DATABASE $Template WITH ALLOW_CONNECTIONS false")
    Template
  }

  /**
    * Dropped with the scope.
    *
    * @param migrated
    *   false for a database without tables
    */
  def scoped(migrated: Boolean = true): URIO[Scope, TestDatabase] =
    ZIO.acquireRelease(ZIO.succeedBlocking(create(migrated)))(database =>
      ZIO.succeedBlocking(execute(User, s"DROP DATABASE ${database.config.name} WITH (FORCE)"))
    )

  private def create(migrated: Boolean): TestDatabase = synchronized {
    val name = s"test_${count.incrementAndGet()}"
    execute(
      User,
      s"CREATE DATABASE $name TEMPLATE ${if (migrated) template else "template0"}"
    )
    new TestDatabase(
      DatabaseConfig(
        host = DatabaseName.assume(server.getHost),
        port = Port.assume(server.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT)),
        name = DatabaseName.assume(name),
        user = DatabaseName.assume(User),
        password = Config.Secret(Password),
        tls = DatabaseTls.Disabled
      )
    )
  }

  private def source(database: String): PGSimpleDataSource = {
    val source = PGSimpleDataSource()
    source.setServerNames(Array(server.getHost))
    source.setPortNumbers(Array(server.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT)))
    source.setDatabaseName(database)
    source.setUser(User)
    source.setPassword(Password)
    source
  }

  private def execute(database: String, sql: String): Unit =
    Using.resource(source(database).getConnection) { connection =>
      Using.resource(connection.createStatement()) { statement =>
        val _ = statement.execute(sql)
      }
    }

}
