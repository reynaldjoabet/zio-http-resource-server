package resourceserver.model

import java.util.regex.{Matcher, Pattern}

import scala.collection.concurrent.TrieMap
import scala.compiletime.constValue

import io.github.iltotore.iron.constraint.string.Match
import io.github.iltotore.iron.Constraint

/**
  * The whole text matches the regular expression `V`. The same rule as iron's `Match`, but the
  * expression is compiled once. With `Match` inside a `DescribedAs`, it is compiled again for each
  * value (iron 3.4.1), which takes far longer than the match itself.
  */
final class CompiledMatch[V <: String]

object CompiledMatch {

  // Never grows without limit: the keys are the expressions written in types, not values that somebody sends.
  private val patterns: TrieMap[String, Pattern] = TrieMap.empty

  /**
    * Called by the code that the check of a value becomes. To check a text yourself, use the type
    * that has the rule.
    */
  def matches(value: String, regex: String): Boolean =
    patterns.getOrElseUpdate(regex, Pattern.compile(listCharacters(regex))).matcher(value).matches

  /**
    * Characters in brackets, such as `[a-z0-9]`.
    */
  private val CharacterClass = Pattern.compile("""\\.|(\[(?:\\.|[^\\\]])+\])""")

  /**
    * The same expression with every character of a class instead of its ranges. Java finds a
    * character of a list in a table, but goes through the ranges one after the other, which takes 2
    * to 3 times as long for a token. A class with characters outside ASCII stays as it is.
    */
  private[model] def listCharacters(regex: String): String =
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
