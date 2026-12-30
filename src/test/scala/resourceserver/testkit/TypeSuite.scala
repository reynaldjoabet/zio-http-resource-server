package resourceserver.testkit

import zio.json.*
import zio.json.ast.Json

import munit.FunSuite
import resourceserver.model.*

/**
  * Checks a rule by the values it accepts and refuses.
  */
abstract class TypeSuite extends FunSuite {

  protected type Check = String => Either[String, Any]

  protected def rule(name: String, checks: Check*)(accepted: String*)(refused: String*): Unit =
    test(s"$name: accepts what its rule allows and refuses the rest") {
      checks.foreach { check =>
        accepted.foreach(v => assert(check(v).isRight, s"refused: ${v.take(200)}"))
        refused.foreach(v => assert(check(v).isLeft, s"accepted: ${v.take(200)}"))
      }
    }

  protected def hidesItsValue(credentials: Either[String, Matchable]*): Unit =
    credentials.foreach { result =>
      val credential = result.fold(message => fail(message), identity)
      assert(credential.toString.endsWith("([redacted])"), credential.getClass)
      assert(munitPrint(credential).endsWith("([redacted])"), credential.getClass)
      assert(!credential.isInstanceOf[Product], credential.getClass)
    }

  private def members(json: String): Map[String, Json] =
    json.fromJson[Map[String, Json]].fold(message => fail(message), identity)

  /**
    * Reads a document and writes it again: no member may be lost or changed.
    */
  protected def keepsEverything[A: JsonCodec](json: String): Unit =
    JsonReader.read[A](json) match {
      case Left(message)   => fail(message)
      case Right(document) => assertEquals(members(document.toJson), members(json))
    }

  protected def refuses[A: JsonCodec](json: String, message: String): Unit =
    JsonReader.read[A](json) match {
      case Left(errorMessage) => assert(errorMessage.contains(message), errorMessage)
      case Right(_)           => fail(s"accepted: $json")
    }

  /**
    * The longest value that is accepted, and one character more. `text` makes a valid value of a
    * length.
    */
  protected def longest(name: String, max: Int, checks: Check*)(
      text: Int => String
  )(using munit.Location): Unit =
    test(s"$name: at most $max characters") {
      checks.foreach { check =>
        assert(check(text(max)).isRight)
        assert(check(text(max + 1)).left.exists(_.contains(s"maximum length of $max")))
      }
    }

}
