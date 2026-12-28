package resourceserver.model

import zio.json.JsonCodec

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
  def includes(otherScope: Scope): Boolean = otherScope.tokens.subsetOf(tokens)

}

object Scope {

  def apply(firstScopeToken: ScopeToken, otherScopeTokens: ScopeToken*): Scope = new Scope(
    otherScopeTokens.toSet + firstScopeToken
  )

  /**
    * Reads tokens separated by single spaces. The empty text, and a space at either end or doubled,
    * give an empty token, which is refused.
    */
  def either(value: String): Either[String, Scope] =
    value
      .split(" ", -1)
      .foldLeft[Either[String, Set[ScopeToken]]](Right(Set.empty)) { (tokens, text) =>
        for {
          foundScopeTokens <- tokens
          token            <- ScopeToken.either(text)
        } yield foundScopeTokens + token
      }
      .map(new Scope(_))

  given JsonCodec[Scope] = JsonCodec.string.transformOrFail(either, _.render)

}
