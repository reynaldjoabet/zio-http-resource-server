package resourceserver.repository.dpop

import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.time.{Duration as JavaDuration, Instant}

import scala.util.Using

import zio.*

import resourceserver.infra.{CommonDatabase, LogContext}
import resourceserver.model.dpop.ProofId
import resourceserver.model.error.AuthError

/**
  * Keeps the used proofs in PostgreSQL, for several servers. The table is made by
  * `db/migration/V1__used_proofs.sql`, which the deployment runs.
  */
final class PostgresUsedProofRepository private (database: CommonDatabase)
    extends UsedProofRepository {

  import PostgresUsedProofRepository.*

  /**
    * One statement, so of several servers at the same moment one changes the row. An expired row
    * that was not deleted yet is used again.
    *
    * The database adds the remaining time to its own clock, so it does not matter how far that
    * clock is from ours.
    */
  def useOnce(proof: ProofId, until: Instant): IO[AuthError.Unavailable, Boolean] =
    Clock.instant.flatMap { now =>
      val seconds = JavaDuration.between(now, until).toMillis.max(0L) / 1000.0 + MarginSeconds
      database
        .run { connection =>
          Using.resource(connection.prepareStatement(Use)) { statement =>
            statement.setBytes(1, hash(proof))
            statement.setDouble(2, seconds)
            statement.executeUpdate() == 1
          }
        }
        .tapErrorCause(cause => ZIO.logErrorCause("Used proofs cannot be read", cause))
        .mapError(_ => AuthError.Unavailable("used proofs"))
    }

  /**
    * Deletes the expired rows, in batches, and says how many.
    */
  private[dpop] val deleteExpired: Task[Int] = {
    val batch = database.run { connection =>
      Using.resource(connection.prepareStatement(DeleteExpired)) { statement =>
        statement.setInt(1, BatchSize)
        statement.executeUpdate()
      }
    }
    def loop(sum: Int): Task[Int] =
      batch.flatMap(count => if (count < BatchSize) ZIO.succeed(sum + count) else loop(sum + count))
    loop(0)
  }

}

object PostgresUsedProofRepository {

  val layer: ZLayer[CommonDatabase, Throwable, UsedProofRepository] =
    ZLayer.scoped(ZIO.serviceWithZIO[CommonDatabase](scoped))

  /**
    * A proof is kept a minute longer than needed, for another server whose clock is behind ours and
    * would still accept it.
    */
  private val MarginSeconds = 60.0

  private val BatchSize = 5000

  private val Use =
    """INSERT INTO used_proof (proof_hash, expires_at)
      |VALUES (?, now() + make_interval(secs => ?))
      |ON CONFLICT (proof_hash) DO UPDATE SET expires_at = excluded.expires_at
      |WHERE used_proof.expires_at <= now()""".stripMargin

  private val DeleteExpired =
    """DELETE FROM used_proof WHERE proof_hash IN (
      |  SELECT proof_hash FROM used_proof WHERE expires_at <= now()
      |  ORDER BY expires_at LIMIT ? FOR UPDATE SKIP LOCKED
      |)""".stripMargin

  /**
    * Fails when the table is not there. Deletes expired rows every minute, as long as the scope is
    * open.
    */
  def scoped(database: CommonDatabase): ZIO[Scope, Throwable, PostgresUsedProofRepository] = {
    val repository = new PostgresUsedProofRepository(database)
    for {
      hasTable <- database.run { connection =>
                    Using.resource(connection.createStatement()) { statement =>
                      val rows =
                        statement.executeQuery("SELECT to_regclass('used_proof') IS NOT NULL")
                      rows.next() && rows.getBoolean(1)
                    }
                  }
      _ <- ZIO
             .fail(IllegalStateException("The table used_proof is missing: run the migrations"))
             .unless(hasTable)
      _ <- repository.deleteExpired
             .flatMap(count =>
               (ZIO.logInfo("Expired proofs deleted") @@ LogContext.kv("count" -> count))
                 .when(count > 0)
             )
             // The next round deletes them
             .catchAllCause(cause => ZIO.logErrorCause("Expired proofs not deleted", cause))
             .schedule(Schedule.spaced(1.minute).jittered)
             .forkScoped
    } yield repository
  }

  private def hash(proof: ProofId): Array[Byte] =
    // The thumbprint always has 43 characters, so two proofs never give the same text
    MessageDigest.getInstance("SHA-256").digest(s"${proof.key} ${proof.jti}".getBytes(UTF_8))

}
