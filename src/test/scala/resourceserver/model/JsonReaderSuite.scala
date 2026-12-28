package resourceserver.model

import zio.json.ast.Json

class JsonReaderSuite extends munit.FunSuite {

  private def accepts(json: String): Boolean = JsonReader.read[Json](json).isRight

  test("refuses numbers that are expensive to round") {
    List(
      "[1e1000000000]",
      "[1E+100]",
      "[-1.5e-999]",
      "[1e0000100]",
      """{"a":"text \" with a quote","b":1e100}""",
      """{"a\":1e100}"""
    ).foreach(json => assert(!accepts(json), json))
  }

  test("accepts other numbers, and any text") {
    List(
      "[1e99, 1.8E9, -2e-7, 1e007, 123456789012345678901234567890, true, false]",
      """{"a":"1e1000000000","b \" 1e999":"1e999"}"""
    ).foreach(json => assert(accepts(json), json))
  }

  test("refuses a tree that is nested too deeply, but not brackets in a text") {
    def nested(depth: Int) = "[" * depth + "]" * depth
    val refused            = Left("Should not be nested so deeply")
    assert(JsonReader.readTree(nested(32)).isRight)
    List(33, 5000, 1000000).foreach { depth =>
      assertEquals(JsonReader.readTree(nested(depth)), refused)
      assertEquals(JsonReader.readTree("{\"a\":" * depth), refused, "never closed")
    }
    val brackets = "[" * 100
    assert(JsonReader.readTree(s"""{"a":"$brackets\\"$brackets"}""").isRight)
  }

}
