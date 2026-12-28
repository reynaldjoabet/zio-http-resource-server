package resourceserver.repository.dpop

import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.time.{Duration as JavaDuration, Instant}

import zio.*

import com.augustnagro.magnum.*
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
  def markUsed(proofId: ProofId, until: Instant): IO[AuthError.Unavailable, Boolean] =
    Clock.instant.flatMap { now =>
      val seconds = JavaDuration.between(now, until).toMillis.max(0L) / 1000.0 + MarginSeconds
      database
        .attemptConnect(insertUnlessUsed(hash(proofId), seconds).run() == 1)
        .tapErrorCause(cause => ZIO.logErrorCause("Used proofs cannot be read", cause))
        .mapError(_ => AuthError.Unavailable("used proofs"))
    }

  /**
    * Deletes the expired rows, in batches, and says how many.
    */
  private[dpop] val deleteExpired: Task[Int] = {
    val batch                     = database.attemptConnect(deleteExpiredBatch.run())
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

  private def insertUnlessUsed(proofHash: Array[Byte], seconds: Double): Update =
    sql"""INSERT INTO used_proof (proof_hash, expires_at)
      |VALUES ($proofHash, now() + make_interval(secs => $seconds))
      |ON CONFLICT (proof_hash) DO UPDATE SET expires_at = excluded.expires_at
      |WHERE used_proof.expires_at <= now()""".stripMargin.update

  // Several rights in one call would mean any of them, not all
  private val hasRights: Query[Boolean] =
    sql"""SELECT has_table_privilege('used_proof', 'SELECT')
      |AND has_table_privilege('used_proof', 'INSERT')
      |AND has_table_privilege('used_proof', 'UPDATE')
      |AND has_table_privilege('used_proof', 'DELETE')""".stripMargin.query[Boolean]

  private val deleteExpiredBatch: Update =
    sql"""DELETE FROM used_proof WHERE proof_hash IN (
      |  SELECT proof_hash FROM used_proof WHERE expires_at <= now()
      |  ORDER BY expires_at LIMIT $BatchSize FOR UPDATE SKIP LOCKED
      |)""".stripMargin.update

  /**
    * Fails when the table is not there or this user may not use it: otherwise the server would
    * start and then refuse every request. Deletes expired rows every minute, as long as the scope
    * is open.
    */
  def scoped(database: CommonDatabase): ZIO[Scope, Throwable, PostgresUsedProofRepository] = {
    val postgresUsedProofRepository = new PostgresUsedProofRepository(database)
    for {
      hasTable <-
        database.attemptConnect(
          sql"SELECT to_regclass('used_proof') IS NOT NULL".query[Boolean].run().contains(true)
        )
      _ <- ZIO
             .fail(IllegalStateException("The table used_proof is missing: run the migrations"))
             .unless(hasTable)
      mayUse <- database.attemptConnect(hasRights.run().contains(true))
      _      <- ZIO
             .fail(
               IllegalStateException(
                 "The database user needs SELECT, INSERT, UPDATE and DELETE on used_proof"
               )
             )
             .unless(mayUse)
      _ <- postgresUsedProofRepository.deleteExpired
             .flatMap(count =>
               (ZIO.logInfo("Expired proofs deleted") @@ LogContext.details("count" -> count))
                 .when(count > 0)
             )
             // The next round deletes them
             .catchAllCause(cause => ZIO.logErrorCause("Expired proofs not deleted", cause))
             .schedule(Schedule.spaced(1.minute).jittered)
             .forkScoped
    } yield postgresUsedProofRepository
  }

  private def hash(proofId: ProofId): Array[Byte] =
    // The thumbprint always has 43 characters, so two proofs never give the same text
    MessageDigest.getInstance("SHA-256").digest(s"${proofId.key} ${proofId.jti}".getBytes(UTF_8))

}
