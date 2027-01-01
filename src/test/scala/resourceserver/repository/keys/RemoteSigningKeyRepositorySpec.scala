package resourceserver.repository.keys

import zio.*
import zio.test.*

import resourceserver.client.keys.SigningKeyClient
import resourceserver.client.keys.SigningKeyClient.Failure
import resourceserver.config.keys.SigningKeyConfig
import resourceserver.infra.HttpClient
import resourceserver.model.{HttpsUrl, NonNegativeDuration}
import resourceserver.model.error.AuthDependency
import resourceserver.model.jose.SignatureAlgorithms
import resourceserver.testkit.TestCredentials.*
import com.nimbusds.jose.jwk.{JWK, JWKSet}

object RemoteSigningKeyRepositorySpec extends ZIOSpecDefault {

  private val config = SigningKeyConfig(HttpsUrl("https://as.example/jwks"))
  private val down   = Failure.UnexpectedStatus(503)

  /**
    * An authorization server whose answer a test can change, and how often it was asked.
    */
  private final class Server(answer: Ref[Either[Failure, List[JWK]]], count: Ref[Int]) {

    val load: IO[Failure, List[JWK]]                            = count.update(_ + 1) *> answer.get.absolve
    def answerWith(next: Either[Failure, List[JWK]]): UIO[Unit] = answer.set(next)
    def calls: UIO[Int]                                         = count.get

  }

  private val start =
    for {
      answer               <- Ref.make[Either[Failure, List[JWK]]](Right(List(serverKey.toPublicJWK)))
      count                <- Ref.make(0)
      server                = Server(answer, count)
      signingKeyRepository <- RemoteSigningKeyRepository.scoped(server.load, config)
    } yield (server, signingKeyRepository)

  private def read(keys: JWK*) =
    SigningKeyClient.read(JWKSet(java.util.List.of(keys*)).toString(false))

  def spec = suite("RemoteSigningKeyRepository")(
    test("the snapshot preserves all matching keys in issuer order") {
      val keys = List[JWK](serverKey.toPublicJWK, serverRSAKey.toPublicJWK, otherKey.toPublicJWK)
      for {
        repository <- RemoteSigningKeyRepository.scoped(ZIO.succeed(keys), config)
        matching   <- repository.find(Some("server"))
        all        <- repository.find(None)
      } yield assertTrue(
        matching.sizeIs == 2,
        matching.head eq keys.head,
        matching.last eq keys.last,
        all eq keys
      )
    },
    test("finds keys without asking again") {
      for {
        (server, signingKeyRepository) <- start
        matchingKeys                   <- signingKeyRepository.find(Some("server"))
        allKeys                        <- signingKeyRepository.find(None)
        calls                          <- server.calls
      } yield assertTrue(matchingKeys.sizeIs == 1, allKeys.sizeIs == 1, calls == 1)
    },
    test("does not start without keys, and stops trying at once when trying does not help") {
      for {
        calls         <- Ref.make(0)
        startupResult <- RemoteSigningKeyRepository
                           .scoped(calls.update(_ + 1) *> ZIO.fail(Failure.Malformed), config)
                           .either
        count <- calls.get
      } yield assertTrue(startupResult.is(_.left) == Failure.Malformed, count == 1)
    },
    test("does not ask again at the start for a document that is too large") {
      val tooLarge = Failure.RequestFailed(HttpClient.Failure.TooLarge)
      for {
        calls <- Ref.make(0)
        fiber <-
          RemoteSigningKeyRepository
            .scoped(calls.update(_ + 1) *> ZIO.fail(tooLarge), config)
            .either
            .fork
        _             <- TestClock.adjust(3.minutes)
        startupResult <- fiber.join
        count         <- calls.get
      } yield assertTrue(startupResult.is(_.left) == tooLarge, count == 1)
    },
    test("waits at most two minutes for a server that is not up yet") {
      for {
        calls <- Ref.make(0)
        fiber <-
          RemoteSigningKeyRepository
            .scoped(calls.update(_ + 1) *> ZIO.fail(down), config)
            .either
            .fork
        _             <- TestClock.adjust(3.minutes)
        startupResult <- fiber.join
        count         <- calls.get
      } yield assertTrue(startupResult.is(_.left) == down, count > 10)
    },
    test("an unknown key waits for an ongoing refresh while known keys stay available") {
      for {
        started <- Promise.make[Nothing, Unit]
        finish  <- Promise.make[Nothing, Unit]
        calls   <- Ref.make(0)
        load     = calls.updateAndGet(_ + 1).flatMap {
                 case 1 => ZIO.succeed(List[JWK](serverKey))
                 case _ => started.succeed(()) *> finish.await.as(List[JWK](serverRSAKey))
               }
        repository <- RemoteSigningKeyRepository.scoped(load, config)
        _          <- TestClock.adjust(7.minutes)
        _          <- started.await
        lookup     <- repository.find(Some("rsa")).fork
        _          <- TestClock.adjust(Duration.Zero)
        known      <- repository.find(Some("server"))
        _          <- finish.succeed(())
        found      <- lookup.join
        count      <- calls.get
      } yield assertTrue(known.sizeIs == 1, found.sizeIs == 1, count == 2)
    },
    test("a scheduled load clears a failed lookup without restarting the reload pause") {
      val frequent =
        config.copy(refreshInterval = NonNegativeDuration(5, java.util.concurrent.TimeUnit.SECONDS))
      for {
        calls <- Ref.make(0)
        load   = calls.updateAndGet(_ + 1).flatMap {
                 case 2 => ZIO.fail(down)
                 case _ => ZIO.succeed(List[JWK](serverKey))
               }
        repository <- RemoteSigningKeyRepository.scoped(load, frequent)
        failed     <- repository.find(Some("unknown")).either
        _          <- TestClock.adjust(7.seconds)
        before     <- calls.get
        absent     <- repository.find(Some("unknown"))
        after      <- calls.get
        _          <- TestClock.adjust(23.seconds)
        due        <- calls.get
        _          <- repository.find(Some("unknown"))
        reloaded   <- calls.get
      } yield assertTrue(failed.isLeft, absent.isEmpty, before == after, reloaded == due + 1)
    },
    test("loads a key that it does not know, once for many requests") {
      for {
        (server, signingKeyRepository) <- start
        _                              <- TestClock.adjust(1.minute)
        _                              <- server.answerWith(Right(List(serverKey, serverRSAKey)))
        keysByRequest                  <- ZIO.foreachPar(1 to 100)(_ => signingKeyRepository.find(Some("rsa")))
        calls                          <- server.calls
      } yield assertTrue(keysByRequest.forall(_.size == 1), calls == 2)
    },
    test("unknown key ids make it ask at most once in 30 seconds") {
      for {
        (server, signingKeyRepository) <- start
        _                              <- TestClock.adjust(1.minute)
        before                         <- server.calls
        keysByRequest                  <- ZIO.foreach(1 to 50)(n => signingKeyRepository.find(Some(s"unknown-$n")))
        during                         <- server.calls
        _                              <- TestClock.adjust(30.seconds)
        _                              <- signingKeyRepository.find(Some("unknown"))
        after                          <- server.calls
      } yield assertTrue(keysByRequest.forall(_.isEmpty), during == before + 1, after == before + 2)
    },
    test("a key is not called unknown when the server could not be asked") {
      for {
        (server, signingKeyRepository) <- start
        _                              <- TestClock.adjust(1.minute)
        _                              <- server.answerWith(Left(down))
        first                          <- signingKeyRepository.find(Some("new")).either
        second                         <- signingKeyRepository.find(Some("new")).either
        known                          <- signingKeyRepository.find(Some("server"))
      } yield assertTrue(first.isLeft, second.isLeft, known.size == 1)
    },
    test("a client that hangs up does not stop the load for the others") {
      for {
        begun  <- Promise.make[Nothing, Unit]
        finish <- Promise.make[Nothing, Unit]
        calls  <- Ref.make(0)
        load    = calls.updateAndGet(_ + 1).flatMap {
                 case 1 => ZIO.succeed(List[JWK](serverKey))
                 case _ => begun.succeed(()) *> finish.await.as(List[JWK](serverKey, serverRSAKey))
               }
        signingKeyRepository <- RemoteSigningKeyRepository.scoped(load, config)
        _                    <- TestClock.adjust(1.minute)
        first                <- signingKeyRepository.find(Some("rsa")).fork
        _                    <- begun.await
        second               <- signingKeyRepository.find(Some("rsa")).fork
        _                    <- first.interrupt
        _                    <- finish.succeed(())
        matchingKeys         <- second.join
        count                <- calls.get
      } yield assertTrue(matchingKeys.size == 1, count == 2)
    },
    test("stops using a key that the server has withdrawn") {
      for {
        (server, signingKeyRepository) <- start
        _                              <- server.answerWith(Right(List(serverRSAKey)))
        _                              <- TestClock.adjust(7.minutes)
        reloadedKeys                   <- signingKeyRepository.find(None)
      } yield assertTrue(reloadedKeys.map(_.getKeyID.nn) == List("rsa"))
    },
    test("keeps the old keys when it cannot load them, but not longer than an hour") {
      for {
        (server, signingKeyRepository) <- start
        _                              <- server.answerWith(Left(down))
        _                              <- TestClock.adjust(50.minutes)
        still                          <- signingKeyRepository.find(Some("server"))
        _                              <- TestClock.adjust(11.minutes)
        tooOld                         <- signingKeyRepository.find(Some("server")).either
        _                              <- server.answerWith(Right(List(serverKey)))
        _                              <- TestClock.adjust(31.seconds)
        again                          <- signingKeyRepository.find(Some("server"))
      } yield assertTrue(still.size == 1, tooOld.isLeft, again.size == 1)
    },
    test("preserves JWK instances across unchanged refreshes so token cache hits survive") {
      for {
        calls <- Ref.make(0)
        load   =
          calls
            .updateAndGet(_ + 1)
            .map(_ => List[JWK](com.nimbusds.jose.jwk.ECKey.Builder(serverKey.toPublicJWK).build))
        repository <- RemoteSigningKeyRepository.scoped(load, config)
        first      <- repository.find(Some("server"))
        _          <- TestClock.adjust(7.minutes)
        second     <- repository.find(Some("server"))
        count      <- calls.get
      } yield assertTrue(count >= 2, first.size == 1, second.size == 1, first.head eq second.head)
    },
    test("recovers immediately on demand once expired keys can be loaded again") {
      for {
        (server, signingKeyRepository) <- start
        _                              <- server.answerWith(Left(down))
        _                              <- TestClock.adjust(61.minutes)
        _                              <- server.answerWith(Right(List(serverKey)))
        recovered                      <- signingKeyRepository.find(Some("server"))
      } yield assertTrue(recovered.sizeIs == 1)
    },
    test("limits how many callers can wait for an unknown key reload") {
      for {
        started <- Promise.make[Nothing, Unit]
        finish  <- Promise.make[Nothing, Unit]
        calls   <- Ref.make(0)
        load     = calls.updateAndGet(_ + 1).flatMap {
                 case 1 => ZIO.succeed(List[JWK](serverKey))
                 case _ =>
                   started.succeed(()) *> finish.await.as(List[JWK](serverKey, serverRSAKey))
               }
        repository <- RemoteSigningKeyRepository.scoped(load, config.copy(maxConcurrentWaiters = 2))
        first      <- repository.find(Some("rsa")).fork
        _          <- started.await
        second     <- repository.find(Some("rsa")).fork
        _          <- TestClock.adjust(Duration.Zero)
        third      <- repository.find(Some("rsa")).either
        _          <- finish.succeed(())
        r1         <- first.join
        r2         <- second.join
      } yield assertTrue(
        third == Left(
          resourceserver.model.error.AuthError.DependencyUnavailable(AuthDependency.SigningKeys)
        ),
        r1.sizeIs == 1,
        r2.sizeIs == 1
      )
    },
    test("leaves out the keys of algorithms that the setting does not have") {
      val onlyPS256                              = valueOf(SignatureAlgorithms.parse("PS256"))
      def read(keys: com.nimbusds.jose.jwk.JWK*) =
        SigningKeyClient.read(JWKSet(java.util.List.of(keys*)).toString(false), onlyPS256)
      assertTrue(
        read(serverKey, serverRSAKey).is(_.right).map(_.getKeyID) == List("rsa"),
        read(serverKey).is(_.left) == Failure.NoUsableKey
      )
    },
    test("reads only public keys that FAPI 2.0 allows") {
      val secret        = com.nimbusds.jose.jwk.OctetSequenceKey.Builder(new Array[Byte](32)).build
      val forEncryption = com.nimbusds.jose.jwk.ECKey
        .Builder(serverKey)
        .keyUse(com.nimbusds.jose.jwk.KeyUse.ENCRYPTION)
        .build
      val (_, edKey) = ed25519("ed")
      assertTrue(
        read(serverKey, serverRSAKey, edKey, secret, forEncryption).is(_.right).sizeIs == 3,
        read(serverKey).is(_.right).forall(!_.isPrivate),
        read(secret).is(_.left) == Failure.NoUsableKey,
        SigningKeyClient.read("[]").is(_.left) == Failure.Malformed
      )
    }
  ) @@ TestAspect.silentLogging @@ TestAspect.timeout(30.seconds)

}
