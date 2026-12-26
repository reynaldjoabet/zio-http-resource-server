package resourceserver.model

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

/**
  * A `scope` (RFC 6749 section 3.3): at least one [[ScopeToken]]. Their order does not matter.
  */
final case class Scope private (tokens: Set[ScopeToken]) derives CanEqual {

  /**
    * The tokens separated by spaces, as OAuth sends them. Sorted, so the same scope always gives
    * the same text.
    */
  def render: String = tokens.toList.sorted[String].mkString(" ")

  /**
    * Whether this scope has every token of the other one, for example of the scope that an API
    * needs.
    */
  def includes(other: Scope): Boolean = other.tokens.subsetOf(tokens)

}

object Scope {

  def apply(first: ScopeToken, others: ScopeToken*): Scope = new Scope(others.toSet + first)

  /**
    * Reads tokens separated by single spaces. The empty text, and a space at either end or doubled,
    * give an empty token, which is refused.
    */
  def either(value: String): Either[String, Scope] =
    value
      .split(" ", -1)
      .foldLeft[Either[String, Set[ScopeToken]]](Right(Set.empty)) { (tokens, text) =>
        for {
          found <- tokens
          token <- ScopeToken.either(text)
        } yield found + token
      }
      .map(new Scope(_))

  given JsonValueCodec[Scope] = JsonCodecs.text(either)(_.render)

}
