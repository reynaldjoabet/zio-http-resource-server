package resourceserver.infra

import java.sql.SQLException
import java.util.concurrent.TimeoutException

import scala.util.control.NoStackTrace

import zio.*
import zio.metrics.Metric

import javax.sql.DataSource
import com.augustnagro.magnum.{sql, DbCodec, DbCon, DbTx}
import com.augustnagro.magnum.magzio.TransactorZIO
import resourceserver.config.database.DatabaseConfig
import resourceserver.model.database.DatabaseTls
import resourceserver.model.NonNegativeDuration
import com.zaxxer.hikari.{HikariConfig, HikariDataSource}

/**
  * A pool of connections to PostgreSQL, with a time limit on every call.
  *
  * A JDBC call blocks its thread and cannot be interrupted. A caller past the limit stops waiting,
  * and PostgreSQL ends the statement at the same limit (`statement_timeout`), which gives the
  * connection back. Callers without a connection wait as fibers and not on blocked threads.
  */
final class PostgresDatabase private (
    transactor: TransactorZIO,
    permits: Semaphore,
    callTimeout: NonNegativeDuration
) {

  /**
    * Each statement of the work is committed on its own.
    */
  def connect[A](work: DbCon ?=> A): Task[A] = runWithPermitAndTimeout(transactor.connect(work))

  /**
    * All statements of the work are committed together, or none.
    */
  def transact[A](work: DbTx ?=> A): Task[A] = runWithPermitAndTimeout(transactor.transact(work))

  // What an application uses. It cannot do anything about a database that fails, so that is a defect, logged once
  // where the request is answered

  /**
    * [[connect]], for a caller that cannot do anything about a failure.
    */
  def connectOrDie[A](work: DbCon ?=> A): UIO[A] = connect(work).orDie

  /**
    * [[transact]], for a caller that cannot do anything about a failure.
    */
  def transactOrDie[A](work: DbTx ?=> A): UIO[A] = transact(work).orDie

  /**
    * A transaction that is undone when the work answers an error, which is then the error of the
    * effect.
    */
  def transactOrRollback[E, A](work: DbTx ?=> Either[E, A]): IO[E, A] =
    transact(work.fold(error => throw PostgresDatabase.Rollback(error), identity)).catchAll {
      // Only thrown one line above, so it holds an E
      case PostgresDatabase.Rollback(error) => ZIO.fail(error.asInstanceOf[E])
      case failure                          => ZIO.die(failure)
    }

  /**
    * Fails when one of the tables is missing, so that a server does not start before the migrations
    * that it needs. A newer database is fine.
    */
  def requireTables(names: List[String]): Task[Unit] =
    connect(
      sql"""SELECT name FROM unnest(string_to_array(${names.mkString(",")}, ','))
            WITH ORDINALITY AS needed (name, position)
            WHERE to_regclass(name) IS NULL ORDER BY position""".query[String].run()
    ).flatMap(missing =>
      ZIO
        .fail(
          IllegalStateException(
            s"Tables are missing: ${missing.mkString(", ")}. Run the migrations"
          )
        )
        .unless(missing.isEmpty)
        .unit
    )

  private def runWithPermitAndTimeout[A](work: Task[A]): Task[A] =
    DependencyCallMetrics.timed(DependencyCallMetrics.Dependency.Database)(
      permits
        .withPermit(work)
        .disconnect
        .timeoutFail(TimeoutException("The database did not answer in time"))(
          Duration.fromScala(callTimeout)
        )
    )

}

object PostgresDatabase {

  /**
    * An `UPDATE` or `DELETE` by key changed some other number of rows than one: a mistake of ours.
    */
  final case class UnexpectedRowCount(count: Int)
      extends RuntimeException(s"Expected to change exactly one row, changed $count")
      with NoStackTrace

  /**
    * Leaves a transaction, which undoes it.
    */
  private final case class Rollback(error: Any) extends RuntimeException with NoStackTrace

  /**
    * For a statement that must change exactly one row. Any other count undoes the transaction.
    */
  def expectOneRow(count: Int): Unit = if (count != 1) throw UnexpectedRowCount(count)

  private val PoolMetricsInterval: Duration = 5.seconds

  private val activeConnections =
    Metric.gauge("database_connections_active", "Connections to the database that are in use")

  private val maxConnections =
    Metric.gauge("database_connections_max", "Connections to the database that can be open")

  /**
    * Connects at once, so that a server does not start without its database. One that cannot be
    * reached yet is tried again for up to 2 minutes; a wrong password is not.
    */
  def scoped(databaseConfig: DatabaseConfig): ZIO[Scope, Throwable, PostgresDatabase] =
    for {
      dataSource <- acquirePool(ZIO.attemptBlocking(HikariDataSource(hikariConfig(databaseConfig))))
      _          <- measureConnections(dataSource)
             .schedule(Schedule.spaced(PoolMetricsInterval))
             .forkScoped
      _          <- maxConnections.set(databaseConfig.poolSize.toDouble)
      transactor <- (ZLayer.succeed[DataSource](dataSource) >>> TransactorZIO.layer).build
      permits    <- Semaphore.make(databaseConfig.poolSize.toLong)
    } yield PostgresDatabase(transactor.get, permits, databaseConfig.callTimeout)

  // Protect each acquisition and its finalizer, but allow shutdown during retry delays.
  private[infra] def acquirePool(createPool: Task[HikariDataSource]): RIO[Scope, HikariDataSource] =
    ZIO
      .acquireRelease(createPool)(pool => ZIO.succeedBlocking(pool.close()))
      .retry(RetrySchedules.startupBackoff.whileInput[Throwable](isUnreachable))

  private def measureConnections(dataSource: HikariDataSource): UIO[Unit] =
    // null until the first connection
    ZIO.foreachDiscard(Option(dataSource.getHikariPoolMXBean))(pool =>
      activeConnections.set(pool.getActiveConnections.toDouble)
    )

  private def hikariConfig(databaseConfig: DatabaseConfig): HikariConfig = {
    val hikari = HikariConfig()
    hikari.setPoolName("database")
    hikari.setJdbcUrl(
      s"jdbc:postgresql://${databaseConfig.host}:${databaseConfig.port}/${databaseConfig.name}"
    )
    hikari.setUsername(databaseConfig.user)
    hikari.setPassword(databaseConfig.password.stringValue)
    hikari.setMaximumPoolSize(databaseConfig.poolSize)
    hikari.setConnectionTimeout(5000L)
    hikari.addDataSourceProperty("ApplicationName", "zio-http-resource-server")
    // For a network that goes silent, when statement_timeout cannot be heard either
    hikari.addDataSourceProperty(
      "socketTimeout",
      (databaseConfig.callTimeout.toSeconds + 8).toString
    )
    hikari.addDataSourceProperty(
      "options",
      s"-c statement_timeout=${databaseConfig.callTimeout.toMillis} " +
        s"-c lock_timeout=${databaseConfig.callTimeout.toMillis} " +
        "-c idle_in_transaction_session_timeout=10000"
    )
    databaseConfig.tls match {
      case DatabaseTls.Verified =>
        hikari.addDataSourceProperty("sslmode", "verify-full")
        // The certificates that the JVM trusts, and not a file in the home directory
        hikari.addDataSourceProperty("sslfactory", "org.postgresql.ssl.DefaultJavaSSLFactory")
      case DatabaseTls.Disabled => hikari.addDataSourceProperty("sslmode", "disable")
    }
    hikari
  }

  /**
    * Class 08 is a failed connection, and 57P03 a database that is still starting.
    */
  private def isUnreachable(failure: Throwable): Boolean =
    Iterator
      .iterate(Option(failure))(_.flatMap(cause => Option(cause.getCause)))
      .takeWhile(_.isDefined)
      .take(10)
      .flatten
      .collect { case sqlException: SQLException => Option(sqlException.getSQLState).getOrElse("") }
      .exists(state => state.startsWith("08") || state == "57P03")

}
