package resourceserver.repository.dpop

import zio.*
import zio.test.*

import com.augustnagro.magnum.*
import resourceserver.config.database.DatabaseConfig
import resourceserver.infra.CommonDatabase
import resourceserver.model.database.{DatabaseUser, PoolSize}
import resourceserver.model.dpop.ProofId
import resourceserver.model.error.AuthError
import resourceserver.model.jose.{JwkThumbprint, JwtId}
import resourceserver.testkit.TestDatabase

object PostgresUsedProofRepositorySpec extends ZIOSpecDefault {

  private val proof =
    ProofId(JwkThumbprint("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"), JwtId("a"))

  private def connect(database: TestDatabase): RIO[Scope, PostgresUsedProofRepository] =
    connect(database.config)

  private def connect(config: DatabaseConfig): RIO[Scope, PostgresUsedProofRepository] =
    CommonDatabase.scoped(config).flatMap(PostgresUsedProofRepository.scoped)

  private val inAMinute = Clock.instant.map(_.plusSeconds(60))

  def spec = suite("PostgresUsedProofRepository")(
    test("of many calls on several servers at the same moment, one is the first") {
      for {
        database <- TestDatabase.scoped()
        servers  <- ZIO.foreach(1 to 3)(_ => connect(database))
        until    <- inAMinute
        rounds   <- ZIO.foreach(1 to 20)(round =>
                    ZIO.foreachPar(1 to 30)(n =>
                      servers(n % 3).useOnce(proof.copy(jti = JwtId.assume(s"$round")), until)
                    )
                  )
      } yield assertTrue(rounds.forall(_.count(identity) == 1))
    },
    test("of many calls for an expired proof that is still there, one is the first") {
      for {
        database <- TestDatabase.scoped()
        used     <- connect(database)
        until    <- inAMinute
        _        <- used.useOnce(proof, until)
        _        <- database.transact(
               sql"UPDATE used_proof SET expires_at = now() - interval '1 second'".update.run()
             )
        found <- ZIO.foreachPar(1 to 50)(_ => used.useOnce(proof, until))
      } yield assertTrue(found.count(identity) == 1)
    },
    test("keeps a proof a minute longer than it is valid, by the clock of the database") {
      for {
        database <- TestDatabase.scoped()
        used     <- connect(database)
        until    <- inAMinute
        _        <- used.useOnce(proof, until)
        seconds  <-
          database.transact(
            sql"SELECT extract(epoch FROM expires_at - now())::bigint FROM used_proof"
              .query[Long]
              .run()
              .head
          )
      } yield assertTrue(seconds >= 110L, seconds <= 120L)
    },
    test("deletes expired proofs in batches, and only those") {
      for {
        database <- TestDatabase.scoped()
        used     <- connect(database)
        until    <- inAMinute
        _        <-
          database.transact(
            sql"INSERT INTO used_proof SELECT sha256(n::text::bytea), now() - interval '1 second' FROM generate_series(1, 12000) n".update
              .run()
          )
        _       <- used.useOnce(proof, until)
        deleted <- used.deleteExpired
        left    <- database.transact(sql"SELECT count(*) FROM used_proof".query[Long].run().head)
        again   <- used.useOnce(proof, until)
      } yield assertTrue(deleted == 12000, left == 1L, !again)
    },
    test("does not start without its table") {
      for {
        database <- TestDatabase.scoped(migrated = false)
        found    <- connect(database).either
      } yield assertTrue(
        found.left.toOption.exists(failure =>
          s"${failure.getMessage}".contains("run the migrations")
        )
      )
    },
    test("needs only the rights that the migration names, and does not start without one of them") {
      val rights                                                    = List("SELECT", "INSERT", "UPDATE", "DELETE")
      def startsWith(database: TestDatabase, granted: List[String]) = {
        val user = s"${database.config.name}_${granted.size}"
        database.transact {
          val _ = sql"CREATE ROLE ${SqlLiteral(user)} LOGIN PASSWORD 'test'".update.run()
          val _ = sql"GRANT USAGE ON SCHEMA public TO ${SqlLiteral(user)}".update.run()
          sql"GRANT ${SqlLiteral(granted.mkString(", "))} ON used_proof TO ${SqlLiteral(user)}".update
            .run()
        } *> connect(
          database.config
            .copy(user = DatabaseUser.assume(user), password = Config.Secret("test"))
        )
      }
      for {
        database <- TestDatabase.scoped()
        until    <- inAMinute
        used     <- startsWith(database, rights)
        first    <- used.useOnce(proof, until)
        again    <- used.useOnce(proof, until)
        deleted  <- used.deleteExpired
        without  <- startsWith(database, rights.init).either
      } yield assertTrue(
        first,
        !again,
        deleted == 0,
        without.left.toOption.exists(failure => s"${failure.getMessage}".contains("DELETE"))
      )
    },
    test("the deployment gives the server nothing but the rows of this table") {
      for {
        database <- TestDatabase.scoped()
        user      = database.config.user: String
        rights   <- database.transact(
                    sql"""SELECT r FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE',
                            'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN']) AS r
                          WHERE has_table_privilege($user, 'used_proof', r)""".query[String].run()
                  )
        more <- database.transact(
                  sql"""SELECT has_schema_privilege($user, 'public', 'CREATE')
                          OR rolsuper OR rolcreatedb OR rolcreaterole
                        FROM pg_roles WHERE rolname = $user""".query[Boolean].run().head
                )
      } yield assertTrue(rights.toSet == Set("SELECT", "INSERT", "UPDATE", "DELETE"), !more)
    },
    test("does not wait for a database that refuses the password") {
      for {
        database <- TestDatabase.scoped()
        wrong     = database.config.copy(password = Config.Secret("wrong"))
        found    <- CommonDatabase.scoped(wrong).either.timed
      } yield assertTrue(found._2.isLeft, found._1.toMillis < 10_000L)
    },
    test("refuses when the database does not answer in time, and works again afterwards") {
      for {
        database <- TestDatabase.scoped()
        used     <- CommonDatabase
                  .scoped(database.config.copy(poolSize = PoolSize(1)))
                  .flatMap(PostgresUsedProofRepository.scoped)
        until  <- inAMinute
        _      <- used.useOnce(proof, until)
        locked <- Promise.make[Nothing, Unit]
        lock   <-
          (locked.succeed(()) *> database.transact {
            val _ = sql"LOCK TABLE used_proof IN ACCESS EXCLUSIVE MODE".update.run()
            sql"SELECT pg_sleep(4)::text".query[String].run()
          }).fork
        _             <- locked.await *> ZIO.sleep(500.millis)
        (time, found) <- used.useOnce(proof, until).either.timed
        _             <- lock.join
        again         <- used.useOnce(proof, until)
      } yield assertTrue(
        found == Left(AuthError.Unavailable("used proofs")),
        time.toMillis < 3500L,
        !again
      )
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging

}
