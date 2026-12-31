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
        freshCheckResult <- after(0)
        half             <- after(149)
        older            <- after(150)
        lastCheckResult  <- after(300)
      } yield assertTrue(
        freshCheckResult == CheckResult.Accepted(None),
        half == CheckResult.Accepted(None),
        List(older, lastCheckResult).forall {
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
      val changedDpopNonceService =
        DpopNonceService(DpopNonceConfig(nonceKey(), previousKey = Some(key)))
      for {
        _              <- TestClock.setTime(now)
        oldCheckResult <- changedDpopNonceService.check(Some(DpopNonceService.createAt(key, now)))
        freshNonce     <- changedDpopNonceService.check(None).map {
                        case CheckResult.Refused(nonce) => Some(nonce)
                        case CheckResult.Accepted(next) => next
                      }
        foundCheckResult <- service.check(freshNonce)
        again            <- changedDpopNonceService.check(freshNonce)
      } yield assertTrue(
        !isRefused(oldCheckResult),
        freshNonce.isDefined,
        isRefused(foundCheckResult),
        !isRefused(again)
      )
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
        _                 <- TestClock.setTime(now)
        foundCheckResults <- zio.ZIO.foreach(sent)(service.check)
      } yield assertTrue(
        foundCheckResults.size == bytes.length + 3,
        foundCheckResults.forall(isRefused)
      )
    },
    test("what it gives after a refusal is accepted") {
      for {
        _                <- TestClock.setTime(now)
        foundCheckResult <- service.check(None)
        again            <- foundCheckResult match {
                   case CheckResult.Refused(freshNonce) => service.check(Some(freshNonce))
                   case other                           => zio.ZIO.succeed(other)
                 }
      } yield assertTrue(isRefused(foundCheckResult), again == CheckResult.Accepted(None))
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
