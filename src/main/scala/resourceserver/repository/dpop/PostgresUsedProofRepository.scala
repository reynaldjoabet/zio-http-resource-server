package resourceserver.repository.dpop

import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.sql.{PreparedStatement, ResultSet, Types}
import java.time.{Duration as JavaDuration, Instant}
import java.util.concurrent.RejectedExecutionException
import java.util.Arrays

import zio.*
import zio.metrics.Metric
import zio.metrics.MetricKeyType.Histogram.Boundaries

import com.augustnagro.magnum.*
import resourceserver.infra.{
  DependencyBreaker,
  LogContext,
  LogRateLimiter,
  MicroBatcher,
  PostgresDatabase,
  Tracing
}
import resourceserver.model.dpop.DpopReplayKey
import resourceserver.model.error.AuthDependency
import resourceserver.model.error.AuthError

/**
  * Keeps the used proofs in PostgreSQL, for several servers. The table is made by
  * `db/migration/V1__used_proofs.sql`, which the deployment runs.
  */
final class PostgresUsedProofRepository private (
    database: PostgresDatabase,
    batcher: MicroBatcher[PostgresUsedProofRepository.PendingProof, Boolean],
    rejectionLogLimiter: LogRateLimiter
) extends UsedProofRepository {

  import PostgresUsedProofRepository.*

  /**
    * The database adds the remaining time to its own clock, so it does not matter how far that
    * clock is from ours.
    */
  // A span of its own: the call to the database belongs to a whole batch, and so to no single request
  def recordIfUnused(
      replayKey: DpopReplayKey,
      expiresAt: Instant
  ): IO[AuthError.DependencyUnavailable, Boolean] = Tracing.span("used_proofs") {
    Clock.instant.flatMap { now =>
      val retentionSeconds =
        JavaDuration.between(now, expiresAt).toMillis.max(0L) / 1000.0 + MarginSeconds
      ZIO
        .acquireReleaseWith(waitingProofs.increment)(_ => waitingProofs.decrement)(_ =>
          Clock.nanoTime.flatMap(enqueued =>
            batcher.submit(PendingProof(hash(replayKey), retentionSeconds, enqueued))
          )
        )
        .tapError {
          case rejected: RejectedExecutionException =>
            rejectionLogLimiter.limit(
              ZIO.logErrorCause("Used proofs batcher rejected request", Cause.fail(rejected))
            )
          case _ => ZIO.unit
        }
        .mapError(_ => Unavailable)
    }
  }

  /**
    * Deletes the expired rows, in batches, and says how many.
    */
  private[dpop] def deleteExpired: Task[Int] = deleteExpiredBatches(200)

  private[dpop] def deleteExpiredBatches(maxBatches: Int): Task[Int] = {
    require(maxBatches > 0)
    val deleteBatch                        = database.connect(deleteExpiredBatch.run())
    def loop(totalDeleted: Int): Task[Int] =
      deleteBatch.flatMap(deletedInBatch =>
        if (deletedInBatch < DeleteBatchSize) ZIO.succeed(totalDeleted + deletedInBatch)
        else if (totalDeleted / DeleteBatchSize + 1 >= maxBatches)
          Metric
            .counter("used_proof_cleanup_budget_total")
            .increment
            .as(totalDeleted + deletedInBatch)
        else loop(totalDeleted + deletedInBatch)
      )
    loop(0)
      .tap(count => Metric.counter("used_proof_deleted_total").incrementBy(count.toLong))
      .timed
      .flatMap((duration, count) =>
        Metric
          .gauge("used_proof_cleanup_duration_seconds")
          .set(duration.toNanos / 1e9)
          .as(count)
      )
  }

}

object PostgresUsedProofRepository {

  val layer: ZLayer[PostgresDatabase, Throwable, UsedProofRepository] =
    withCleanupBudget(200)

  def withCleanupBudget(maxBatches: Int): ZLayer[PostgresDatabase, Throwable, UsedProofRepository] =
    ZLayer.scoped(ZIO.serviceWithZIO[PostgresDatabase](db => open(db, maxBatches)))

  /**
    * A proof is kept a minute longer than needed, for another server whose clock is behind ours and
    * would still accept it.
    */
  private val MarginSeconds = 60.0

  private val DeleteBatchSize = 5000

  // One batch is sent after the other. Two at the same moment were not faster in the load test (`bench/loadtest`), and
  // slower with a slow disk, because one waited for the other
  private val MaxInsertBatchSize = 500
  // Far more than the requests that the server works on. An answer takes at most as long as three calls
  private val MaxWaitingProofs = 1000

  private val Unavailable: AuthError.DependencyUnavailable =
    new AuthError.DependencyUnavailable(AuthDependency.ProofStore)

  private val CleanupInterval: Duration = 10.seconds

  private val queueDelay = Metric.histogram(
    "used_proof_queue_delay_seconds",
    "Time the first item of each replay batch spent waiting for the writer",
    Boundaries.fromChunk(Chunk(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5))
  )

  private val batchDuration = Metric.histogram(
    "used_proof_batch_duration_seconds",
    Boundaries.fromChunk(Chunk(0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 2.0))
  )

  private val batchSize = Metric.histogram(
    "used_proof_batch_size",
    "Number of DPoP proofs written together in one database statement",
    Boundaries.fromChunk(Chunk(1, 2, 5, 10, 25, 50, 100, 250, 500))
  )

  private val waitingProofs = Metric.gauge(
    "used_proof_waiting",
    "DPoP proof checks currently waiting for or executing a database batch"
  )

  private final class HashKey(val bytes: Array[Byte]) {

    private val cachedHash: Int = Arrays.hashCode(bytes)

    override def hashCode(): Int = cachedHash

    override def equals(other: Any): Boolean = other match {
      case that: HashKey => Arrays.equals(bytes, that.bytes)
      case _             => false
    }

  }

  /**
    * @param retentionSeconds
    *   how long to keep it
    */
  private final class PendingProof(
      val hash: Array[Byte],
      val retentionSeconds: Double,
      val enqueued: Long
  ) {

    val key: HashKey = HashKey(hash)

  }

  /**
    * For each proof, whether this is its first use. The same one can be there several times: only
    * the first of them can get `true`.
    */
  private def markAll(
      database: PostgresDatabase
  )(pendingProofs: Chunk[PendingProof]): Task[Chunk[Boolean]] =
    batchSize.update(pendingProofs.size.toDouble) *>
      database
        .connect(insertUnlessUsed(pendingProofs.distinctBy(_.key)).run())
        .timed
        .flatMap((duration, result) => batchDuration.update(duration.toNanos / 1e9).as(result))
        .map { insertedHashes =>
          val insertedKeys = scala.collection.mutable.HashSet.from(
            insertedHashes.iterator.map(HashKey(_))
          )
          pendingProofs.map(pendingProof => insertedKeys.remove(pendingProof.key))
        }
        .tapErrorCause(cause => ZIO.logErrorCause("Used proofs cannot be read", cause))

  /**
    * Gives the hashes of those that were not used before.
    *
    * One statement, so of several servers at the same moment one changes the row. An expired row
    * that was not deleted yet is used again. Always in the same order, so that two servers with the
    * same proofs do not wait for each other for ever.
    */
  private def insertUnlessUsed(pendingProofs: Chunk[PendingProof]): Returning[Array[Byte]] = {
    val hashes           = SqlArray("bytea", pendingProofs.map(_.hash).toArray)
    val retentionSeconds =
      SqlArray("float8", pendingProofs.map(proof => Double.box(proof.retentionSeconds)).toArray)
    sql"""INSERT INTO used_proof (proof_hash, expires_at)
      |SELECT proof_hash, now() + make_interval(secs => seconds)
      |FROM unnest($hashes, $retentionSeconds) AS sent (proof_hash, seconds)
      |ORDER BY proof_hash
      |ON CONFLICT (proof_hash) DO UPDATE SET expires_at = excluded.expires_at
      |WHERE used_proof.expires_at <= now()
      |RETURNING proof_hash""".stripMargin.returning[Array[Byte]]
  }

  /**
    * A list as one parameter, so that the statement is the same for every number of proofs and is
    * prepared once.
    */
  private final class SqlArray(val elementType: String, val elements: Array[? <: AnyRef])

  private given DbCodec[SqlArray] {

    val queryRepr: String = "?"
    val cols: IArray[Int] = IArray(Types.ARRAY)

    def writeSingle(sqlArray: SqlArray, statement: PreparedStatement, position: Int): Unit =
      statement.setArray(
        position,
        statement.getConnection.createArrayOf(
          sqlArray.elementType,
          sqlArray.elements.asInstanceOf[Array[AnyRef | Null]]
        )
      )

    // It is only sent
    def readSingle(resultSet: ResultSet, position: Int): SqlArray =
      throw UnsupportedOperationException()

    def readSingleOption(resultSet: ResultSet, position: Int): Option[SqlArray] =
      throw UnsupportedOperationException()

  }

  // Several rights in one call would mean any of them, not all
  private val hasRequiredPrivilegesQuery: Query[Boolean] =
    sql"""SELECT has_table_privilege('used_proof', 'SELECT')
      |AND has_table_privilege('used_proof', 'INSERT')
      |AND has_table_privilege('used_proof', 'UPDATE')
      |AND has_table_privilege('used_proof', 'DELETE')""".stripMargin.query[Boolean]

  // An array, and not `IN (SELECT ...)`: for that, PostgreSQL reads the whole table for each batch, which took 5 times
  // as long with a million proofs
  private val deleteExpiredBatch: Update =
    sql"""DELETE FROM used_proof WHERE proof_hash = ANY(ARRAY(
      |  SELECT proof_hash FROM used_proof WHERE expires_at <= now()
      |  ORDER BY expires_at LIMIT $DeleteBatchSize FOR UPDATE SKIP LOCKED
      |))""".stripMargin.update

  /**
    * Fails when the table is not there or this user may not use it: otherwise the server would
    * start and then refuse every request. Deletes expired rows regularly, as long as the scope is
    * open.
    */
  def scoped(database: PostgresDatabase): ZIO[Scope, Throwable, PostgresUsedProofRepository] =
    open(database, 200)

  private def open(
      database: PostgresDatabase,
      maxBatches: Int
  ): ZIO[Scope, Throwable, PostgresUsedProofRepository] =
    for {
      tableExists <-
        database.connect(
          sql"SELECT to_regclass('used_proof') IS NOT NULL".query[Boolean].run().contains(true)
        )
      _ <- ZIO
             .fail(IllegalStateException("The table used_proof is missing: run the migrations"))
             .unless(tableExists)
      hasRequiredPrivileges <- database.connect(hasRequiredPrivilegesQuery.run().contains(true))
      _                     <- ZIO
             .fail(
               IllegalStateException(
                 "The database user needs SELECT, INSERT, UPDATE and DELETE on used_proof"
               )
             )
             .unless(hasRequiredPrivileges)
      breaker <- DependencyBreaker.make("used_proofs", 2)
      batcher <-
        MicroBatcher.scoped[PendingProof, Boolean](MaxInsertBatchSize, MaxWaitingProofs) { batch =>
          Clock.nanoTime.flatMap(now => queueDelay.update((now - batch.head.enqueued) / 1e9)) *>
            breaker.protect[Throwable, Chunk[Boolean]](
              RejectedExecutionException("Replay writes paused"),
              _ => true
            )(markAll(database)(batch))
        }
      rejectionLogLimiter <- LogRateLimiter.make(10)
      repository           = PostgresUsedProofRepository(database, batcher, rejectionLogLimiter)
      _                   <- repository
             .deleteExpiredBatches(maxBatches)
             .flatMap(count =>
               (ZIO.logInfo("Expired proofs deleted") @@ LogContext.details("count" -> count))
                 .when(count > 0)
             )
             // The next round deletes them
             .catchAllCause(cause => ZIO.logErrorCause("Expired proofs not deleted", cause))
             .schedule(Schedule.spaced(CleanupInterval).jittered)
             .forkScoped
    } yield repository

  private def hash(replayKey: DpopReplayKey): Array[Byte] =
    // The thumbprint always has 43 characters, so two proofs never give the same text
    MessageDigest
      .getInstance("SHA-256")
      .digest(s"${replayKey.jkt} ${replayKey.jti}".getBytes(UTF_8))

}
