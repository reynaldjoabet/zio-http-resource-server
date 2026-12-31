package resourceserver.service

import resourceserver.model.error.AccessTokenError
import resourceserver.model.token.TokenClaimsPolicy
import resourceserver.model.UnreadMember

/**
  * Refuses what the authorization server says about a token and this API cannot act on. Skipping it
  * would give the sender more than was allowed: all accounts of a user and not only one, or the
  * rights of the user for somebody who only acts for them.
  */
private[service] object UnsupportedClaims {

  def requireAbsent(
      authorizationDetails: Option[UnreadMember],
      act: Option[UnreadMember],
      policy: TokenClaimsPolicy = TokenClaimsPolicy.Strict
  ): Either[AccessTokenError, Unit] =
    List(
      Option.unless(policy.allowAuthorizationDetails)(
        "authorization_details" -> authorizationDetails
      ),
      Option.unless(policy.allowAct)("act" -> act)
    ).flatten
      .collectFirst { case (name, Some(_)) => AccessTokenError.UnsupportedClaim(name) }
      .toLeft(())

}
