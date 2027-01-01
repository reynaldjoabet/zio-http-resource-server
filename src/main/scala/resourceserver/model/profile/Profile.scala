package resourceserver.model.profile

import zio.json.JsonCodec

import io.github.iltotore.iron.zioJson.given
import resourceserver.model.{ClientId, OAuthScope}
import resourceserver.model.jose.Subject

/**
  * What this API knows about the caller.
  */
final case class Profile(subject: Subject, client: ClientId, scope: Option[OAuthScope])
    derives JsonCodec
