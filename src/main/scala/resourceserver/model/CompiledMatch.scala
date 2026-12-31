package resourceserver.model

import java.util.concurrent.ConcurrentHashMap
import java.util.regex.{Matcher, Pattern}

import scala.compiletime.constValue

import io.github.iltotore.iron.constraint.string.Match
import io.github.iltotore.iron.Constraint

/**
  * The whole text matches the regular expression `V`. The same rule as iron's `Match`, but the
  * expression is compiled once. Simple ASCII character-class and compact-JWS patterns run as
  * allocation-free loops instead of allocating a [[Matcher]] on every check.
  */
final class CompiledMatch[V <: String]

object CompiledMatch {

  // Never grows without limit: the keys are the expressions written in types, not values that somebody sends.
  private val matchers: ConcurrentHashMap[String, String => Boolean] = ConcurrentHashMap()

  /**
    * Called by the code that the check of a value becomes. To check a text yourself, use the type
    * that has the rule.
    */
  def matches(value: String, regex: String): Boolean = {
    val existing = matchers.get(regex)
    val matcher  =
      if (existing != null) existing
      else {
        val compiled = compile(regex)
        val previous = matchers.putIfAbsent(regex, compiled)
        if (previous != null) previous else compiled
      }
    matcher(value)
  }

  private val CompactJwsRegex = "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"

  private val Token68Regex = "[A-Za-z0-9._~+/-]+=*"

  private val HttpTargetRegex =
    "(?i)https?://(?![/:@])(?:[a-z0-9._~:/@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++(?:[?#](?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})*+)?"

  private val SingleAsciiClass =
    Pattern.compile("""^(\[(?:\\.|[^\\\]])+\])(\+|\{(\d+)(?:,(\d+))?\})$""")

  private val Base64UrlTable: Array[Boolean] = asciiTable("[A-Za-z0-9_-]")

  private val Token68Table: Array[Boolean] = asciiTable("[A-Za-z0-9._~+/-]")

  private val HttpTargetCharTable: Array[Boolean] =
    asciiTable("[A-Za-z0-9._~:/@!$&'()*+,;=\\[\\]-]")

  private val HttpTargetQueryCharTable: Array[Boolean] =
    asciiTable("[A-Za-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]")

  private val HexTable: Array[Boolean] = asciiTable("[0-9A-Fa-f]")

  private def compile(regex: String): String => Boolean =
    if (regex == CompactJwsRegex) matchesCompactJws
    else if (regex == Token68Regex) matchesToken68
    else if (regex == HttpTargetRegex) matchesHttpTarget
    else
      compileAsciiClass(regex).getOrElse {
        val pattern = Pattern.compile(regex)
        (value: String) => pattern.matcher(value).matches
      }

  private def compileAsciiClass(regex: String): Option[String => Boolean] = {
    val m = SingleAsciiClass.matcher(regex)
    if (!m.matches) None
    else {
      val classText = m.group(1)
      val quant     = m.group(2)
      // Escapes, nested classes and negation can match outside ASCII.
      val asciiOnly = classText.forall(_ < 128) && !classText.startsWith("[^") &&
        !classText.contains("\\") && !classText.drop(1).contains("[")
      if (!asciiOnly) None
      else {
        val table            = asciiTable(classText)
        val (minLen, maxLen) =
          if (quant == "+") (1, Int.MaxValue)
          else {
            val lo = m.group(3).toInt
            val hi = Option(m.group(4)).map(_.toInt).getOrElse(lo)
            (lo, hi)
          }
        Some { (value: String) =>
          val len = value.length
          if (len < minLen || len > maxLen) false
          else {
            var i  = 0
            var ok = true
            while (i < len && ok) {
              val c = value.charAt(i)
              if (c >= 128 || !table(c.toInt)) ok = false
              i += 1
            }
            ok
          }
        }
      }
    }
  }

  private def matchesToken68(value: String): Boolean = {
    val len = value.length
    if (len == 0) return false
    var i = 0
    while (i < len && { val c = value.charAt(i); c < 128 && Token68Table(c.toInt) }) i += 1
    if (i == 0) return false
    while (i < len && value.charAt(i) == '=') i += 1
    i == len
  }

  private def matchesCompactJws(value: String): Boolean = {
    val len    = value.length
    var i      = 0
    var dots   = 0
    var segLen = 0
    while (i < len) {
      val c = value.charAt(i)
      if (c == '.') {
        if (segLen == 0 || dots == 2) return false
        dots += 1
        segLen = 0
      } else if (c < 128 && Base64UrlTable(c.toInt)) {
        segLen += 1
      } else {
        return false
      }
      i += 1
    }
    dots == 2 && segLen > 0
  }

  private def matchesHttpTarget(value: String): Boolean = {
    val len   = value.length
    val start =
      if (len > 8 && value.regionMatches(true, 0, "https://", 0, 8)) 8
      else if (len > 7 && value.regionMatches(true, 0, "http://", 0, 7)) 7
      else return false
    val first = value.charAt(start)
    if (first == '/' || first == ':' || first == '@' || first == '?' || first == '#') return false
    var i             = start
    var inQueryOrFrag = false
    while (i < len) {
      val c = value.charAt(i)
      if (c == '%') {
        if (i + 2 >= len) return false
        val h1 = value.charAt(i + 1)
        val h2 = value.charAt(i + 2)
        if (h1 >= 128 || h2 >= 128 || !HexTable(h1.toInt) || !HexTable(h2.toInt)) return false
        i += 3
      } else if (!inQueryOrFrag && (c == '?' || c == '#')) {
        inQueryOrFrag = true
        i += 1
      } else if (
        c < 128 &&
        (if (inQueryOrFrag) HttpTargetQueryCharTable(c.toInt) else HttpTargetCharTable(c.toInt))
      ) {
        i += 1
      } else {
        return false
      }
    }
    true
  }

  private def asciiTable(charClass: String): Array[Boolean] = {
    val predicate = Pattern.compile(charClass).asMatchPredicate
    Array.tabulate(128)(c => predicate.test(c.toChar.toString))
  }

  /**
    * Characters in brackets, such as `[a-z0-9]`.
    */
  private val CharacterClass = Pattern.compile("""\\.|(\[(?:\\.|[^\\\]])+\])""")

  /**
    * The same expression with every character of a class instead of its ranges. Java finds a
    * character of a list in a table, but goes through the ranges one after the other, which takes 2
    * to 3 times as long for a token. A class with characters outside ASCII stays as it is.
    */
  private[model] def expandAsciiCharClasses(regex: String): String =
    CharacterClass
      .matcher(regex)
      .replaceAll { patternMatch =>
        val characterClass = Option(patternMatch.group(1)).map(Pattern.compile(_).asMatchPredicate)
        val listed         = characterClass.map(isInClass =>
          (Char.MinValue to Char.MaxValue).filter(char => isInClass.test(char.toString))
        )
        Matcher.quoteReplacement(listed match {
          case Some(chars) if chars.nonEmpty && chars.last < 128 =>
            chars.map(char => f"\\x${char.toInt}%02X").mkString("[", "", "]")
          case _ => patternMatch.group
        })
      }

  inline given [V <: String] => Constraint[String, CompiledMatch[V]] {

    /**
      * The compiler folds `value == value` to `true` for a literal only. Iron checks that one while
      * compiling, as for a `Match`; any other value is checked at run time.
      */
    override inline def test(inline value: String): Boolean = inline (value == value) match {
      case true => Match.given_Constraint_String_Match[V].test(value)
      case _    => matches(value, constValue[V])
    }

    override inline def message: String = "Should match " + constValue[V]

  }

}
