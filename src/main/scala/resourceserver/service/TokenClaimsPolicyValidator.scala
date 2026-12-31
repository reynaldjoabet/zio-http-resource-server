package resourceserver.service

import resourceserver.model.error.AccessTokenError
import resourceserver.model.token.TokenClaimsPolicy
import resourceserver.model.UnreadMember

/**
  * Refuses what the authorization server says about a token and this API cannot act on. Skipping it
  * would give the sender more than was allowed: all accounts of a user and not only one, or the
  * rights of the user for somebody who only acts for them.
  */
private[service] object TokenClaimsPolicyValidator {

  def validate(
      authorizationDetails: Option[UnreadMember],
      act: Option[UnreadMember],
      policy: TokenClaimsPolicy = TokenClaimsPolicy.Strict
  ): Either[AccessTokenError, Unit] =
    if (!policy.allowAuthorizationDetails && authorizationDetails.isDefined)
      Left(AccessTokenError.UnsupportedClaim("authorization_details"))
    else if (!policy.allowAct && act.isDefined)
      Left(AccessTokenError.UnsupportedClaim("act"))
    else Right(())

}
