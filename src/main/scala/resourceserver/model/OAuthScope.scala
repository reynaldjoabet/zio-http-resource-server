package resourceserver.model

import zio.json.JsonCodec

/**
  * A `scope` (RFC 6749 section 3.3): at least one [[ScopeToken]]. Their order does not matter.
  */
final case class OAuthScope private (tokens: Set[ScopeToken]) derives CanEqual {

  /**
    * The tokens separated by spaces, as OAuth sends them. Sorted, so the same scope always gives
    * the same text.
    */
  def render: String = tokens.toList.sorted[String].mkString(" ")

  /**
    * Whether this scope has every token of the other one, for example of the scope that an API
    * needs.
    */
  def includes(otherScope: OAuthScope): Boolean = otherScope.tokens.subsetOf(tokens)

}

object OAuthScope {

  def apply(firstScopeToken: ScopeToken, otherScopeTokens: ScopeToken*): OAuthScope =
    new OAuthScope(
      otherScopeTokens.toSet + firstScopeToken
    )

  /**
    * Reads tokens separated by single spaces. The empty text, and a space at either end or doubled,
    * give an empty token, which is refused.
    */
  def either(value: String): Either[String, OAuthScope] =
    value
      .split(" ", -1)
      .foldLeft[Either[String, Set[ScopeToken]]](Right(Set.empty)) { (tokens, text) =>
        for {
          parsedTokens <- tokens
          token        <- ScopeToken.either(text)
        } yield parsedTokens + token
      }
      .map(new OAuthScope(_))

  given JsonCodec[OAuthScope] = JsonCodec.string.transformOrFail(either, _.render)

}
