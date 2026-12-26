package resourceserver.model.introspection

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import resourceserver.model.*

// RFC 7662, OAuth 2.0 Token Introspection.

/**
  * What the authorization server knows about a token (section 2.2). The other members are skipped:
  * the claims come from the token itself, whose signature was checked.
  *
  * @param active
  *   whether the token can be used now. False when it is unknown, expired, revoked or not for the
  *   caller
  */
final case class IntrospectionResponse(active: Boolean) derives CanEqual

object IntrospectionResponse {
  given JsonValueCodec[IntrospectionResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
