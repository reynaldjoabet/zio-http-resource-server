package resourceserver.service.dpop

import java.util.Base64

import zio.test.*

import resourceserver.config.dpop.DpopNonceConfig
import resourceserver.model.dpop.{DpopNonce, DpopNonceKey}
import resourceserver.service.dpop.DpopNonceService.CheckResult
import resourceserver.testkit.TestCredentials.{nonceKey, now}

object DpopNonceServiceSpec extends ZIOSpecDefault {

  private val key     = nonceKey()
  private val service = DpopNonceService(DpopNonceConfig(key))

  /**
    * What becomes of a nonce that was made this many seconds ago.
    */
  private def after(seconds: Long, by: DpopNonceKey = key) =
    TestClock.setTime(now) *> service.check(
      Some(DpopNonceService.createAt(by, now.minusSeconds(seconds)))
    )

  private def isRefused(checked: CheckResult): Boolean = checked match {
    case CheckResult.Refused(_)  => true
    case CheckResult.Accepted(_) => false
  }

  def spec = suite("DpopNonceService")(
    test("accepts a nonce, and gives another one after half of its lifetime") {
      for {
        fresh <- after(0)
        half  <- after(149)
        older <- after(150)
        last  <- after(300)
      } yield assertTrue(
        fresh == CheckResult.Accepted(None),
        half == CheckResult.Accepted(None),
        List(older, last).forall {
          case CheckResult.Accepted(Some(_)) => true
          case _                             => false
        }
      )
    },
    test("refuses a nonce that is too old") {
      after(301).map(checked => assertTrue(isRefused(checked)))
    },
    test("accepts a nonce of a server whose clock is a little ahead, and not of one far ahead") {
      after(-5).zipWith(after(-6))((little, far) => assertTrue(!isRefused(little), isRefused(far)))
    },
    test("refuses a nonce of another key") {
      after(0, by = nonceKey())
        .map(checked => assertTrue(isRefused(checked)))
    },
    test("accepts a nonce of the previous key, and makes new ones with the new key") {
      val changed = DpopNonceService(DpopNonceConfig(nonceKey(), previousKey = Some(key)))
      for {
        _          <- TestClock.setTime(now)
        old        <- changed.check(Some(DpopNonceService.createAt(key, now)))
        freshNonce <- changed.check(None).map {
                        case CheckResult.Refused(nonce) => Some(nonce)
                        case CheckResult.Accepted(next) => next
                      }
        found <- service.check(freshNonce)
        again <- changed.check(freshNonce)
      } yield assertTrue(!isRefused(old), freshNonce.isDefined, isRefused(found), !isRefused(again))
    },
    test("refuses no nonce, another text and one with any byte changed") {
      val bytes   = Base64.getUrlDecoder.decode(DpopNonceService.createAt(key, now))
      val changed = bytes.indices.map(index =>
        DpopNonce.assume(
          Base64.getUrlEncoder.withoutPadding
            .encodeToString(bytes.updated(index, (bytes(index) ^ 1).toByte))
        )
      )
      val sent = None :: (DpopNonce("a") :: DpopNonce("&&") :: changed.toList).map(Some(_))
      for {
        _     <- TestClock.setTime(now)
        found <- zio.ZIO.foreach(sent)(service.check)
      } yield assertTrue(found.size == 39, found.forall(isRefused))
    },
    test("what it gives after a refusal is accepted") {
      for {
        _     <- TestClock.setTime(now)
        found <- service.check(None)
        again <- found match {
                   case CheckResult.Refused(freshNonce) => service.check(Some(freshNonce))
                   case other                           => zio.ZIO.succeed(other)
                 }
      } yield assertTrue(isRefused(found), again == CheckResult.Accepted(None))
    },
    test("refuses a key that is too short or not random, and never prints one") {
      def read(bytes: Array[Byte]) =
        DpopNonceKey.either(Base64.getEncoder.encodeToString(bytes)).isLeft
      assertTrue(
        read(new Array[Byte](32)),
        read(Array.tabulate(16)(_.toByte)),
        DpopNonceKey.either("?").isLeft,
        !read(Array.tabulate(32)(_.toByte)),
        DpopNonceConfig(key).toString.contains("[redacted]")
      )
    }
  )

}
