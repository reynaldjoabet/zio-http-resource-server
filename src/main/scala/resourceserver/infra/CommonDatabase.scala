package resourceserver.infra

import java.sql.SQLException
import java.util.concurrent.TimeoutException

import zio.*
import zio.metrics.Metric

import javax.sql.DataSource
import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.DbCon
import resourceserver.config.database.DatabaseConfig
import resourceserver.model.database.DatabaseTls
import com.zaxxer.hikari.{HikariConfig, HikariDataSource}

/**
  * A pool of connections to PostgreSQL, with a time limit on every call.
  *
  * A JDBC call blocks its thread and cannot be interrupted. A caller past the limit stops waiting,
  * and PostgreSQL ends the statement at the same limit (`statement_timeout`), which gives the
  * connection back. Callers without a connection wait as fibers and not on blocked threads.
  */
final class CommonDatabase private (transactor: TransactorZIO, permits: Semaphore) {

  /**
    * Each statement of the work is committed on its own.
    */
  def connect[A](work: DbCon ?=> A): Task[A] =
    CommonCallTimer.timed(CommonCallTimer.Dependency.Database)(
      permits
        .withPermit(transactor.connect(work))
        .disconnect
        .timeoutFail(TimeoutException("The database did not answer in time"))(
          CommonDatabase.CallTimeout
        )
    )

}

object CommonDatabase {

  private val CallTimeout: Duration = 2.seconds

  private val MeasureEvery: Duration = 5.seconds

  private val activeConnections =
    Metric.gauge("database_connections_active", "Connections to the database that are in use")

  private val maxConnections =
    Metric.gauge("database_connections_max", "Connections to the database that can be open")

  /**
    * Connects at once, so that a server does not start without its database. One that cannot be
    * reached yet is tried again for up to 2 minutes; a wrong password is not.
    */
  def scoped(config: DatabaseConfig): ZIO[Scope, Throwable, CommonDatabase] =
    for {
      dataSource <- ZIO.fromAutoCloseable(
                      ZIO
                        .attemptBlocking(HikariDataSource(settings(config)))
                        .retry(CommonRetry.untilUp.whileInput[Throwable](isUnreachable))
                    )
      _ <- measureConnections(dataSource)
             .schedule(Schedule.spaced(MeasureEvery))
             .forkScoped
      _          <- maxConnections.set(config.poolSize.toDouble)
      transactor <- (ZLayer.succeed[DataSource](dataSource) >>> TransactorZIO.layer).build
      permits    <- Semaphore.make(config.poolSize.toLong)
    } yield new CommonDatabase(transactor.get, permits)

  private def measureConnections(dataSource: HikariDataSource): UIO[Unit] =
    // null until the first connection
    ZIO.foreachDiscard(Option(dataSource.getHikariPoolMXBean))(pool =>
      activeConnections.set(pool.getActiveConnections.toDouble)
    )

  private def settings(config: DatabaseConfig): HikariConfig = {
    val hikari = HikariConfig()
    hikari.setPoolName("database")
    hikari.setJdbcUrl(s"jdbc:postgresql://${config.host}:${config.port}/${config.name}")
    hikari.setUsername(config.user)
    hikari.setPassword(config.password.stringValue)
    hikari.setMaximumPoolSize(config.poolSize)
    hikari.setConnectionTimeout(5000L)
    hikari.addDataSourceProperty("ApplicationName", "zio-http-resource-server")
    // For a network that goes silent, when statement_timeout cannot be heard either
    hikari.addDataSourceProperty("socketTimeout", "10")
    hikari.addDataSourceProperty(
      "options",
      s"-c statement_timeout=${CallTimeout.toMillis} -c lock_timeout=${CallTimeout.toMillis} " +
        "-c idle_in_transaction_session_timeout=10000"
    )
    config.tls match {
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
      .collect { case found: SQLException => Option(found.getSQLState).getOrElse("") }
      .exists(state => state.startsWith("08") || state == "57P03")

}
