package resourceserver.model

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.any.DescribedAs
import resourceserver.testkit.TypeSuite

class CompiledMatchSuite extends TypeSuite {

  import CompiledMatchSuite.*

  rule("CompiledMatch", Code.either)("ab", "zz")("", "a", "abc", "AB", "ab\n", " ab")

  test("Unicode classes keep the full regex semantics") {
    assert(CompiledMatch.matches("aЖ", "[aЖ]+"))
    assert(CompiledMatch.matches("😀", "[a😀]+"))
  }

  test("the message is the expression, or the description around it") {
    assertEquals(
      "x".refineEither[CompiledMatch["[a-z]{2}"]].left.toOption,
      Some("Should match [a-z]{2}")
    )
    assertEquals(Code.either("x").left.toOption, Some("Should be two letters"))
  }

  test("a literal is checked while compiling, and a value that is not known then is refused") {
    assertEquals(Code("ab"): String, "ab")
    assert(compileErrors("Code(\"abc\")").contains("Should be two letters"))
    assert(compileErrors("Code(\"ab\".reverse)").nonEmpty)
  }

  test("listing the characters of a class changes nothing for any text") {
    val random = scala.util.Random(1)
    val pieces =
      Vector(
        "https://",
        "HTTP://",
        "a",
        "K",
        "z",
        "0",
        ":",
        "/",
        "%4f",
        "%4",
        ".",
        "=",
        "[",
        "]"
      ) ++
        Vector("\\", "-", "^", "\n", " ", "\"", "é", "\u212A", "\u017F", "example")
    val texts = (Char.MinValue to Char.MaxValue).map(_.toString) ++
      Vector.fill(20_000)(
        Vector.fill(random.between(0, 9))(pieces(random.nextInt(pieces.size))).mkString
      ) ++
      Vector("aB0.c-_.d", "aB0.c-_.", "a" * 43, "_" * 43, "a" * 42)
    expressions.foreach { expression =>
      val originalPattern = java.util.regex.Pattern.compile(expression)
      val expandedPattern =
        java.util.regex.Pattern.compile(CompiledMatch.expandAsciiCharClasses(expression))
      assertEquals(
        texts.filter(text =>
          originalPattern.matcher(text).matches != expandedPattern.matcher(text).matches
        ),
        Vector.empty[String],
        expression
      )
      assert(texts.exists(originalPattern.matcher(_).matches), expression)
    }
  }

  test("the classes in the expressions of the types are listed") {
    assertEquals(CompiledMatch.expandAsciiCharClasses("[a-c_]+\\.x"), "[\\x5F\\x61\\x62\\x63]+\\.x")
    assertEquals(CompiledMatch.expandAsciiCharClasses("[^:]\\[[a-é]"), "[^:]\\[[a-é]")
  }

}

object CompiledMatchSuite {

  // The ones that the types have, and what could go wrong with others
  private val expressions = List(
    "[\\x20-\\x7E]+",
    "[\\x21\\x23-\\x5B\\x5D-\\x7E]+",
    "[\\x20\\x21\\x23-\\x5B\\x5D-\\x7E]+",
    "[^:]+|(?i)[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++",
    "(?i)(?!https?:(?!//[^/?@:]))[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++",
    "(?i)https://(?![/?:@])(?:[a-z0-9._~:/?@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++",
    "(?i)https?://(?![/:@])(?:[a-z0-9._~:/@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++",
    "[A-Za-z0-9_-]{43}",
    "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+",
    "[A-Za-z0-9!#$%&'*+.^_`|~-]+",
    "[A-Za-z0-9._~+/-]+=*",
    "[A-Za-z0-9._-]{1,64}",
    "\\[[a-c]\\]",
    "[a-é]+"
  )

  type Code = Code.T
  object Code
      extends RefinedSubtype[String, DescribedAs[CompiledMatch[
        "[a-z]{2}"
      ], "Should be two letters"]]

}
