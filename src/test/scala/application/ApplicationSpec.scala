package application

import java.net.{ConnectException, InetSocketAddress, Socket}
import java.time.Instant
import java.util.concurrent.TimeUnit.MINUTES

import scala.util.Using

import zio.*
import zio.http.{handler, Method, Request, Response, Routes}
import zio.json.JsonDecoder
import zio.test.*

import com.augustnagro.magnum.*
import resourceserver.http.error.ApiError
import resourceserver.http.middleware.AuthMiddleware
import resourceserver.http.ApiDefinition
import resourceserver.infra.PostgresDatabase
import resourceserver.model.{NonNegativeDuration, Scope as OAuthScope, ScopeToken}
import resourceserver.model.token.{AccessTokenClaims, Acr, AuthenticationRequirements}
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
  private def notes(database: PostgresDatabase) = ApiDefinition(
    List(Read, Write),
    (auth: AuthMiddleware) =>
      auth.protect(OAuthScope(Read), OAuthScope(Write))(
        Routes(
          Method.GET / "notes" -> handler { (_: Request) =>
            for {
              accessTokenClaims <- ZIO.service[AccessTokenClaims]
              user               = accessTokenClaims.sub: String
              count             <-
                database.connectOrDie(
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

  private def api(database: Option[PostgresDatabase]): Task[ApiDefinition] =
    ZIO
      .fromOption(database)
      .orElseFail(IllegalStateException("No database"))
      .tap(_.requireTables(List("note")))
      .map(notes)

  private def withNotes(testDatabase: TestDatabase) = testDatabase.transact {
    val _ = sql"CREATE TABLE note (owner text NOT NULL)".update.run()
    val _ = sql"GRANT SELECT ON note TO resource_server".update.run()
    sql"INSERT INTO note VALUES ('anna'), ('anna'), ('ben')".update.run()
  }

  private def connectionRefused(port: Int): Task[Boolean] = ZIO.attemptBlocking {
    Using.resource(Socket()) { socket =>
      try {
        socket.connect(InetSocketAddress("127.0.0.1", port), 1000)
        false
      } catch {
        case _: ConnectException => true
      }
    }
  }

  def spec = suite("an application with the server as a library")(
    test("has its own routes, protected, with the database of the server") {
      for {
        testDatabase           <- TestDatabase.scoped()
        _                      <- withNotes(testDatabase)
        testResourceServer     <- TestResourceServer.start(testDatabase = Some(testDatabase), api = api)
        unauthenticatedReply   <- TestHttpClient.send(testResourceServer.port, "/notes")
        notesReply             <- testResourceServer.call("GET", "/notes", "notes:read", user = "anna")
        insufficientScopeReply <-
          testResourceServer.call("POST", "/notes", "notes:read", user = "anna")
        conflictReply <- testResourceServer.call("POST", "/notes", "notes:write", user = "anna")
        // The example of this project is not there unless the application adds it
        profileReply  <- testResourceServer.call("GET", "/me", "profile:read")
        metadataReply <-
          TestHttpClient.send(testResourceServer.port, "/.well-known/oauth-protected-resource/v1")
      } yield assertTrue(
        unauthenticatedReply.status == 401,
        (notesReply.status, notesReply.body) == (200, "anna has 2"),
        notesReply.headers.get("x-content-type-options").contains("nosniff"),
        insufficientScopeReply.status == 403,
        insufficientScopeReply.body.contains("insufficient_scope"),
        conflictReply.status == 409,
        conflictReply.body == """{"error":"conflict","error_description":"Too many 'notes'"}""",
        profileReply.status == 404,
        metadataReply.body.contains(""""scopes_supported":["notes:read","notes:write"]""")
      )
    },
    test("does not start when its API cannot be made") {
      for {
        testDatabase <- TestDatabase.scoped()
        failure      <- TestResourceServer.start(testDatabase = Some(testDatabase), api = api).flip
      } yield assertTrue(
        failure.getMessage.contains("API"),
        failure.getMessage.contains("Tables are missing: note")
      )
    },
    test("can still use the database while its own scope closes") {
      for {
        testDatabase     <- TestDatabase.scoped()
        _                <- withNotes(testDatabase)
        noteCountOnClose <- Promise.make[Nothing, Long]
        server           <- ZIO.scoped(
                    TestResourceServer.start(
                      testDatabase = Some(testDatabase),
                      api = database =>
                        api(database) <* ZIO.addFinalizer(
                          ZIO.foreachDiscard(database)(
                            _.connectOrDie(sql"SELECT count(*) FROM note".query[Long].run().head)
                              .flatMap(noteCountOnClose.succeed(_))
                          )
                        )
                    )
                  )
        noteCount <-
          noteCountOnClose.poll.someOrFail(IllegalStateException("Did not close")).flatten
        apiPortClosed     <- connectionRefused(server.port)
        metricsPortClosed <- connectionRefused(server.metricsPort)
      } yield assertTrue(noteCount == 3L, apiPortClosed, metricsPortClosed)
    },
    test("undoes a transaction that ends with an error, or that changes too many rows") {
      for {
        testDatabase   <- TestDatabase.scoped()
        _              <- withNotes(testDatabase)
        _              <- testDatabase.transact(sql"GRANT DELETE ON note TO resource_server".update.run())
        database       <- PostgresDatabase.scoped(testDatabase.config)
        rollbackResult <- database.transactOrRollback {
                            val _ = sql"DELETE FROM note".update.run()
                            Left("no"): Either[String, Unit]
                          }.either
        rowCountExit <-
          database
            .transactOrDie(
              PostgresDatabase.expectOneRow(sql"DELETE FROM note WHERE owner = 'anna'".update.run())
            )
            .exit
        count <- database.connectOrDie(sql"SELECT count(*) FROM note".query[Long].run().head)
      } yield assertTrue(rollbackResult == Left("no"), rowCountExit.isFailure, count == 3L)
    },
    test("runs Docker-free with in-memory proof store, auto-derived scopes, step-up auth, and custom claims") {
      final case class TenantClaims(tenant: String) derives JsonDecoder
      val readScope   = ScopeToken("items:read")
      val writeScope  = ScopeToken("items:write")
      val stepUp      = AuthenticationRequirements(NonNegativeDuration(5, MINUTES), List(Acr("mfa")))
      val inMemoryApi = ApiDefinition(auth =>
        auth.protect(OAuthScope(readScope), OAuthScope(writeScope), stepUp)(
          Routes(
            Method.GET / "items" -> handler { (req: Request) =>
              ZIO.serviceWith[AccessTokenClaims] { claims =>
                val tenant = claims.decodeTokenClaims[TenantClaims].map(_.tenant).getOrElse("none")
                val tag    = req.headers.get("X-Client-Tag").getOrElse("")
                Response.text(s"$tenant:$tag")
              }
            },
            Method.POST / "items" -> handler(Response.ok)
          )
        )
      )
      for {
        server <- TestResourceServer.start(
                    api = _ => ZIO.succeed(inMemoryApi),
                    inMemoryProofStore = true
                  )
        readReply <- server.call(
                       "GET",
                       "/items",
                       "items:read",
                       headers = List("X-Client-Tag" -> "v2"),
                       extraClaims = Map("tenant" -> "\"acme\"")
                     )
        noStepUp  <- server.call("POST", "/items", "items:write")
        steppedUp <- server.call(
                       "POST",
                       "/items",
                       "items:write",
                       authTime = Some(Instant.now.minusSeconds(10)),
                       acr = Some("mfa")
                     )
        metadata <- TestHttpClient.send(server.port, "/.well-known/oauth-protected-resource/v1")
      } yield assertTrue(
        readReply.status == 200,
        readReply.body == "acme:v2",
        noStepUp.status == 401,
        steppedUp.status == 200,
        metadata.body.contains(""""scopes_supported":["items:read","items:write"]""")
      )
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging @@ TestAspect.timeout(60.seconds)

}
