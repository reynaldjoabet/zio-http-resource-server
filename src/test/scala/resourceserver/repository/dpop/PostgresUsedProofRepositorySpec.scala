package resourceserver.repository.dpop

import java.util.concurrent.TimeUnit.SECONDS

import zio.*
import zio.test.*

import com.augustnagro.magnum.*
import resourceserver.config.database.DatabaseConfig
import resourceserver.infra.PostgresDatabase
import resourceserver.model.database.{DatabaseUser, PoolSize}
import resourceserver.model.dpop.DpopReplayKey
import resourceserver.model.error.AuthDependency
import resourceserver.model.error.AuthError
import resourceserver.model.jose.{JwkThumbprint, JwtId}
import resourceserver.model.NonNegativeDuration
import resourceserver.testkit.TestDatabase

object PostgresUsedProofRepositorySpec extends ZIOSpecDefault {

  private val proof =
    DpopReplayKey(JwkThumbprint("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"), JwtId("a"))

  private def connect(testDatabase: TestDatabase): RIO[Scope, PostgresUsedProofRepository] =
    connect(testDatabase.config)

  private def connect(databaseConfig: DatabaseConfig): RIO[Scope, PostgresUsedProofRepository] =
    PostgresDatabase.scoped(databaseConfig).flatMap(PostgresUsedProofRepository.scoped)

  private val inAMinute = Clock.instant.map(_.plusSeconds(60))

  def spec = suite("PostgresUsedProofRepository")(
    test("upgrading V1 to V2 preserves recorded proofs and applies the storage settings") {
      for {
        database <- TestDatabase.scoped(migrated = false)
        _        <- database.applyMigration("V1__used_proofs.sql")
        _        <-
          database.transact(
            sql"INSERT INTO used_proof VALUES (sha256('recorded'::bytea), now() + interval '1 minute')".update
              .run()
          )
        _         <- database.applyMigration("V2__tune_used_proofs.sql")
        preserved <-
          database.transact(
            sql"SELECT count(*) FROM used_proof WHERE proof_hash = sha256('recorded'::bytea)"
              .query[Long]
              .run()
              .head
          )
        tuned <-
          database.transact(
            sql"SELECT 'fillfactor=80' = ANY(reloptions) FROM pg_class WHERE oid = 'used_proof'::regclass"
              .query[Boolean]
              .run()
              .head
          )
      } yield assertTrue(preserved == 1L, tuned)
    },
    test("of many calls on several servers at the same moment, one is the first") {
      for {
        testDatabase <- TestDatabase.scoped()
        servers      <- ZIO.foreach(1 to 3)(_ => connect(testDatabase))
        expiresAt    <- inAMinute
        rounds       <-
          ZIO.foreach(1 to 20)(round =>
            ZIO.foreachPar(1 to 30)(n =>
              servers(n % 3).recordIfUnused(proof.copy(jti = JwtId.assume(s"$round")), expiresAt)
            )
          )
      } yield assertTrue(rounds.forall(_.count(identity) == 1))
    },
    test("records thousands of proofs that arrive at the same moment, each of them once") {
      for {
        testDatabase        <- TestDatabase.scoped()
        usedProofRepository <- connect(testDatabase)
        expiresAt           <- inAMinute
        // As many as can wait. Each fails when the queue is too short or a batch is too large for the database
        recordAll = ZIO.foreachPar(Chunk.fromIterable(1 to 5000))(n =>
                      usedProofRepository
                        .recordIfUnused(proof.copy(jti = JwtId.assume(s"many-$n")), expiresAt)
                    )
        first <- recordAll
        again <- recordAll
      } yield assertTrue(first.forall(identity), !again.exists(identity))
    },
    test("of servers that get the same proofs together with others, one is the first for each") {
      for {
        testDatabase <- TestDatabase.scoped()
        servers      <- ZIO.foreach(1 to 3)(_ => connect(testDatabase))
        expiresAt    <- inAMinute
        // Each in another order, and each proof twice on each server
        resultsByServer <-
          ZIO.foreachPar(servers.toVector.zipWithIndex)((server, seed) =>
            ZIO.foreachPar(
              scala.util.Random(seed).shuffle(Vector.range(0, 400) ++ Vector.range(0, 400))
            )(n =>
              server.recordIfUnused(proof.copy(jti = JwtId.assume(s"$n")), expiresAt).map(n -> _)
            )
          )
        first = resultsByServer.flatten.collect { case (n, true) => n }
        rows <- testDatabase.transact(sql"SELECT count(*) FROM used_proof".query[Long].run().head)
      } yield assertTrue(first.sorted == Vector.range(0, 400), rows == 400L)
    },
    test("of many calls for an expired proof that is still there, one is the first") {
      for {
        testDatabase                <- TestDatabase.scoped()
        postgresUsedProofRepository <- connect(testDatabase)
        expiresAt                   <- inAMinute
        _                           <- postgresUsedProofRepository.recordIfUnused(proof, expiresAt)
        _                           <- testDatabase.transact(
               sql"UPDATE used_proof SET expires_at = now() - interval '1 second'".update.run()
             )
        firstUseFlags <-
          ZIO.foreachPar(1 to 50)(_ => postgresUsedProofRepository.recordIfUnused(proof, expiresAt))
      } yield assertTrue(firstUseFlags.count(identity) == 1)
    },
    test("keeps a proof a minute longer than it is valid, by the clock of the database") {
      for {
        testDatabase                <- TestDatabase.scoped()
        postgresUsedProofRepository <- connect(testDatabase)
        expiresAt                   <- inAMinute
        _                           <- postgresUsedProofRepository.recordIfUnused(proof, expiresAt)
        seconds                     <-
          testDatabase.transact(
            sql"SELECT extract(epoch FROM expires_at - now())::bigint FROM used_proof"
              .query[Long]
              .run()
              .head
          )
      } yield assertTrue(seconds >= 110L, seconds <= 120L)
    },
    test("deletes expired proofs in batches, and only those") {
      for {
        testDatabase                <- TestDatabase.scoped()
        postgresUsedProofRepository <- connect(testDatabase)
        expiresAt                   <- inAMinute
        _                           <-
          testDatabase.transact(
            sql"INSERT INTO used_proof SELECT sha256(n::text::bytea), now() - interval '1 second' FROM generate_series(1, 12000) n".update
              .run()
          )
        _       <- postgresUsedProofRepository.recordIfUnused(proof, expiresAt)
        first   <- postgresUsedProofRepository.deleteExpiredBatches(1)
        deleted <- postgresUsedProofRepository.deleteExpired
        left    <-
          testDatabase.transact(sql"SELECT count(*) FROM used_proof".query[Long].run().head)
        again <- postgresUsedProofRepository.recordIfUnused(proof, expiresAt)
      } yield assertTrue(first == 5000, deleted == 7000, left == 1L, !again)
    },
    test("does not start without its table") {
      for {
        testDatabase     <- TestDatabase.scoped(migrated = false)
        connectionResult <- connect(testDatabase).either
      } yield assertTrue(
        connectionResult.left.toOption.exists(failure =>
          s"${failure.getMessage}".contains("run the migrations")
        )
      )
    },
    test("needs only the rights that the migration names, and does not start without one of them") {
      val rights                                                        = List("SELECT", "INSERT", "UPDATE", "DELETE")
      def startsWith(testDatabase: TestDatabase, granted: List[String]) = {
        val user = s"${testDatabase.config.name}_${granted.size}"
        testDatabase.transact {
          val _ = sql"CREATE ROLE ${SqlLiteral(user)} LOGIN PASSWORD 'test'".update.run()
          val _ = sql"GRANT USAGE ON SCHEMA public TO ${SqlLiteral(user)}".update.run()
          sql"GRANT ${SqlLiteral(granted.mkString(", "))} ON used_proof TO ${SqlLiteral(user)}".update
            .run()
        } *> connect(
          testDatabase.config
            .copy(user = DatabaseUser.assume(user), password = Config.Secret("test"))
        )
      }
      for {
        testDatabase                <- TestDatabase.scoped()
        expiresAt                   <- inAMinute
        postgresUsedProofRepository <- startsWith(testDatabase, rights)
        first                       <- postgresUsedProofRepository.recordIfUnused(proof, expiresAt)
        again                       <- postgresUsedProofRepository.recordIfUnused(proof, expiresAt)
        deleted                     <- postgresUsedProofRepository.deleteExpired
        without                     <- startsWith(testDatabase, rights.init).either
      } yield assertTrue(
        first,
        !again,
        deleted == 0,
        without.left.toOption.exists(failure => s"${failure.getMessage}".contains("DELETE"))
      )
    },
    test("the deployment gives the server nothing but the rows of this table") {
      for {
        testDatabase <- TestDatabase.scoped()
        user          = testDatabase.config.user: String
        rights       <- testDatabase.transact(
                    sql"""SELECT r FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE',
                            'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN']) AS r
                          WHERE has_table_privilege($user, 'used_proof', r)""".query[String].run()
                  )
        more <- testDatabase.transact(
                  sql"""SELECT has_schema_privilege($user, 'public', 'CREATE')
                          OR rolsuper OR rolcreatedb OR rolcreaterole
                        FROM pg_roles WHERE rolname = $user""".query[Boolean].run().head
                )
      } yield assertTrue(rights.toSet == Set("SELECT", "INSERT", "UPDATE", "DELETE"), !more)
    },
    test("names every table that is missing, in the order in which they are asked for") {
      for {
        testDatabase       <- TestDatabase.scoped()
        commonDatabase     <- PostgresDatabase.scoped(testDatabase.config)
        missingTablesError <-
          commonDatabase.requireTables(List("used_proof", "notes", "other.accounts")).flip
        allThere <- commonDatabase.requireTables(List("used_proof")).either
        none     <- commonDatabase.requireTables(Nil).either
      } yield assertTrue(
        missingTablesError.getMessage == "Tables are missing: notes, other.accounts. Run the migrations",
        allThere.isRight,
        none.isRight
      )
    },
    test("does not wait for a database that refuses the password") {
      for {
        testDatabase                 <- TestDatabase.scoped()
        wrongDatabaseConfig           = testDatabase.config.copy(password = Config.Secret("wrong"))
        (duration, connectionResult) <- PostgresDatabase.scoped(wrongDatabaseConfig).either.timed
      } yield assertTrue(connectionResult.isLeft, duration.toMillis < 10_000L)
    },
    test("refuses when the database does not answer in time, and works again afterwards") {
      for {
        testDatabase                <- TestDatabase.scoped()
        postgresUsedProofRepository <- PostgresDatabase
                                         .scoped(
                                           testDatabase.config.copy(
                                             poolSize = PoolSize(1),
                                             callTimeout = NonNegativeDuration(2, SECONDS)
                                           )
                                         )
                                         .flatMap(PostgresUsedProofRepository.scoped)
        expiresAt <- inAMinute
        _         <- postgresUsedProofRepository.recordIfUnused(proof, expiresAt)
        lock      <- testDatabase.transact {
                  val _ = sql"LOCK TABLE used_proof IN ACCESS EXCLUSIVE MODE".update.run()
                  sql"SELECT pg_sleep(4)::text".query[String].run()
                }.fork
        // Wait for PostgreSQL to grant the lock before timing the blocked call.
        _ <- testDatabase
               .transact {
                 sql"""SELECT EXISTS (
            SELECT FROM pg_locks
            WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database())
              AND relation = 'used_proof'::regclass
              AND mode = 'AccessExclusiveLock' AND granted
          )""".query[Boolean].run().contains(true)
               }
               .repeat(Schedule.recurUntil[Boolean](identity).addDelay(_ => 20.millis))
               .timeoutFail(new IllegalStateException("Table lock was not observed"))(5.seconds)
        (time, recordResult) <-
          postgresUsedProofRepository.recordIfUnused(proof, expiresAt).either.timed
        _     <- lock.join
        again <- postgresUsedProofRepository.recordIfUnused(proof, expiresAt)
      } yield assertTrue(
        recordResult == Left(AuthError.DependencyUnavailable(AuthDependency.ProofStore)),
        time.toMillis < 3500L,
        !again
      )
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging

}
