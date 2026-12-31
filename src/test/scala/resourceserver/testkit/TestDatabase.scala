package resourceserver.testkit

import java.nio.file.{Files, Path}
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.TimeUnit.SECONDS
import java.util.UUID

import scala.jdk.CollectionConverters.*
import scala.util.Using

import zio.{Config, Scope, UIO, URIO, ZIO, ZLayer}

import javax.sql.DataSource
import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.DbTx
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

  private[resourceserver] def applyMigration(file: String): UIO[Unit] =
    ZIO.succeedBlocking(
      TestDatabase.execute(config.name, Files.readString(TestDatabase.Migrations.resolve(file)))
    )

  def transact[A](work: DbTx ?=> A): UIO[A] =
    ZIO
      .serviceWithZIO[TransactorZIO](_.transact(work))
      .provide(
        ZLayer.succeed[DataSource](TestDatabase.dataSource(config.name)),
        TransactorZIO.layer
      )
      .orDie

}

object TestDatabase {

  private val User             = "postgres"
  private val ApiUser          = "resource_server"        // Owns nothing, as in production
  private val Password         = UUID.randomUUID.toString // Docker opens the port to the local network
  private val Template         = "template_with_tables"
  private val databaseSequence = AtomicInteger()

  // Of the application, which runs the tests in its own folder
  private val Migrations = Path.of("src/main/resources/db/migration")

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
    execute(User, s"CREATE ROLE $ApiUser LOGIN PASSWORD '$Password'")
    execute(User, s"CREATE DATABASE $Template")
    execute(Template, "REVOKE ALL ON SCHEMA public FROM PUBLIC")
    execute(Template, s"GRANT USAGE ON SCHEMA public TO $ApiUser") // as the deployment does
    migrations.foreach(execute(Template, _))
    // What the deployment runs after them, so that a missing right fails a test and not production
    execute(
      Template,
      Files
        .readString(Migrations.resolve("afterMigrate.sql"))
        .replace("${api_user}", ApiUser)
    )
    // A database with a connection cannot be copied, so nobody may connect to this one any more
    execute(User, s"ALTER DATABASE $Template WITH ALLOW_CONNECTIONS false")
    Template
  }

  // In the order of their versions, as Flyway runs them
  private def migrations: List[String] =
    Using
      .resource(Files.list(Migrations))(_.toList)
      .asScala
      .toList
      .filter(_.getFileName.toString.startsWith("V"))
      .sortBy(_.getFileName.toString.drop(1).takeWhile(_.isDigit).toInt)
      .map(Files.readString)

  /**
    * Dropped with the scope.
    *
    * @param migrated
    *   false for a database without tables
    */
  def scoped(migrated: Boolean = true): URIO[Scope, TestDatabase] =
    ZIO.acquireRelease(ZIO.succeedBlocking(create(migrated)))(testDatabase =>
      ZIO.succeedBlocking(execute(User, s"DROP DATABASE ${testDatabase.config.name} WITH (FORCE)"))
    )

  private def create(migrated: Boolean): TestDatabase = synchronized {
    val name = s"test_${databaseSequence.incrementAndGet()}"
    execute(
      User,
      s"CREATE DATABASE $name TEMPLATE ${if (migrated) template else "template0"}"
    )
    new TestDatabase(
      DatabaseConfig(
        host = DatabaseHost.assume(server.getHost),
        port = Port.assume(server.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT)),
        name = DatabaseName.assume(name),
        user = DatabaseUser.assume(ApiUser),
        password = Config.Secret(Password),
        tls = DatabaseTls.Disabled,
        // Not the 2 seconds of production: on a busy build server a correct request would be answered with 503
        callTimeout = NonNegativeDuration(8, SECONDS)
      )
    )
  }

  private def dataSource(database: String): PGSimpleDataSource = {
    val dataSource = PGSimpleDataSource()
    dataSource.setServerNames(Array(server.getHost))
    dataSource.setPortNumbers(Array(server.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT)))
    dataSource.setDatabaseName(database)
    dataSource.setUser(User)
    dataSource.setPassword(Password)
    // Without these, one connection that gets no answer stops all tests, because `create` lets one test in at a time
    dataSource.setLoginTimeout(30)
    dataSource.setSocketTimeout(60) // for one statement; the slowest is a migration
    dataSource
  }

  /**
    * With JDBC, for the text of the migration and for statements that cannot run in a transaction.
    */
  private def execute(database: String, sql: String): Unit =
    Using.resource(dataSource(database).getConnection) { connection =>
      Using.resource(connection.createStatement()) { statement =>
        val _ = statement.execute(sql)
      }
    }

}
