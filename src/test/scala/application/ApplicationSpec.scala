package application

import zio.*
import zio.http.{handler, Method, Request, Response, Routes}
import zio.test.*

import com.augustnagro.magnum.*
import resourceserver.http.error.ApiError
import resourceserver.http.middleware.AuthMiddleware
import resourceserver.http.ApiDefinition
import resourceserver.infra.CommonDatabase
import resourceserver.model.{Scope as OAuthScope, ScopeToken}
import resourceserver.model.token.AccessTokenClaims
import resourceserver.testkit.{TestDatabase, TestHttpClient, TestResourceServer}

/**
  * Uses the server as an application does that has it as a library. So this is in a package of its
  * own, which can only reach what is public.
  */
object ApplicationSpec extends ZIOSpecDefault {

  private val Read  = ScopeToken("notes:read")
  private val Write = ScopeToken("notes:write")

  /**
    * `GET /notes` counts the notes of the user in the database, and `POST /notes` refuses.
    */
  private def notes(database: CommonDatabase) = ApiDefinition(
    List(Read, Write),
    (auth: AuthMiddleware) =>
      auth.protect(OAuthScope(Read), OAuthScope(Write))(
        Routes(
          Method.GET / "notes" -> handler { (_: Request) =>
            for {
              claims <- ZIO.service[AccessTokenClaims]
              user    = claims.sub: String
              count  <-
                database.run(
                  sql"SELECT count(*) FROM note WHERE owner = $user".query[Long].run().head
                )
            } yield Response.text(s"$user has $count")
          },
          Method.POST / "notes" -> handler((_: Request) =>
            ZIO.fail(ApiError.Conflict("Too many \"notes\"").response)
          )
        )
      )
  )

  private def api(database: Option[CommonDatabase]): Task[ApiDefinition] =
    ZIO
      .fromOption(database)
      .orElseFail(IllegalStateException("No database"))
      .tap(_.requireTables(List("note")))
      .map(notes)

  private def withNotes(database: TestDatabase) = database.transact {
    val _ = sql"CREATE TABLE note (owner text NOT NULL)".update.run()
    val _ = sql"GRANT SELECT ON note TO resource_server".update.run()
    sql"INSERT INTO note VALUES ('anna'), ('anna'), ('ben')".update.run()
  }

  def spec = suite("an application with the server as a library")(
    test("has its own routes, protected, with the database of the server") {
      for {
        database <- TestDatabase.scoped()
        _        <- withNotes(database)
        server   <- TestResourceServer.start(database = Some(database), api = api)
        noToken  <- TestHttpClient.send(server.port, "/notes")
        anna     <- server.call("GET", "/notes", "notes:read", user = "anna")
        onlyRead <- server.call("POST", "/notes", "notes:read", user = "anna")
        refused  <- server.call("POST", "/notes", "notes:write", user = "anna")
        // The example of this project is not there unless the application adds it
        me       <- server.call("GET", "/me", "profile:read")
        metadata <- TestHttpClient.send(server.port, "/.well-known/oauth-protected-resource/v1")
      } yield assertTrue(
        noToken.status == 401,
        (anna.status, anna.body) == (200, "anna has 2"),
        anna.headers.get("x-content-type-options").contains("nosniff"),
        onlyRead.status == 403,
        onlyRead.body.contains("insufficient_scope"),
        refused.status == 409,
        refused.body == """{"error":"conflict","error_description":"Too many 'notes'"}""",
        me.status == 404,
        metadata.body.contains(""""scopes_supported":["notes:read","notes:write"]""")
      )
    },
    test("does not start when its API cannot be made") {
      for {
        database <- TestDatabase.scoped()
        failure  <- TestResourceServer.start(database = Some(database), api = api).flip
      } yield assertTrue(
        failure.getMessage.contains("API"),
        failure.getMessage.contains("Tables are missing: note")
      )
    },
    test("can still use the database while its own scope closes") {
      for {
        database <- TestDatabase.scoped()
        _        <- withNotes(database)
        closed   <- Promise.make[Nothing, Long]
        _        <- ZIO.scoped(
               TestResourceServer.start(
                 database = Some(database),
                 api = found =>
                   api(found) <* ZIO.addFinalizer(
                     ZIO.foreachDiscard(found)(
                       _.run(sql"SELECT count(*) FROM note".query[Long].run().head)
                         .flatMap(closed.succeed(_))
                     )
                   )
               )
             )
        count <- closed.poll.someOrFail(IllegalStateException("Did not close")).flatten
      } yield assertTrue(count == 3L)
    },
    test("undoes a transaction that ends with an error, or that changes too many rows") {
      for {
        database <- TestDatabase.scoped()
        _        <- withNotes(database)
        _        <- database.transact(sql"GRANT DELETE ON note TO resource_server".update.run())
        shared   <- CommonDatabase.scoped(database.config)
        refused  <- shared.runOrRollback {
                     val _ = sql"DELETE FROM note".update.run()
                     Left("no"): Either[String, Unit]
                   }.either
        tooMany <-
          shared
            .runInTransaction(
              CommonDatabase.expectOne(sql"DELETE FROM note WHERE owner = 'anna'".update.run())
            )
            .exit
        count <- shared.run(sql"SELECT count(*) FROM note".query[Long].run().head)
      } yield assertTrue(refused == Left("no"), tooMany.isFailure, count == 3L)
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging @@ TestAspect.timeout(60.seconds)

}
