package resourceserver.model.profile

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import com.github.plokhotnyuk.jsoniter_scala.macros.JsonCodecMaker
import io.github.iltotore.iron.jsoniter.given
import resourceserver.model.{ClientId, Scope}
import resourceserver.model.jose.Subject

/**
  * What this API knows about the caller.
  */
final case class Profile(subject: Subject, client: ClientId, scope: Option[Scope])

object Profile {
  given JsonValueCodec[Profile] = JsonCodecMaker.make
}
