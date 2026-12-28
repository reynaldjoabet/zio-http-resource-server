package resourceserver.service.introspection

import java.util.UUID

import zio.{Clock, UIO, URLayer, ZIO, ZLayer}
import zio.json.*

import resourceserver.config.introspection.IntrospectionConfig
import resourceserver.config.token.AccessTokenConfig
import resourceserver.model.introspection.*
import com.nimbusds.jose.{JOSEObjectType, JWSHeader, JWSObject, Payload}
import resourceserver.model.*
import resourceserver.model.jose.*

/**
  * Makes the signed JWT with which this API proves who it is (`private_key_jwt`, RFC 7523).
  */
trait ClientAssertionService {

  /**
    * A new one for each request: the server may refuse one that it has seen.
    */
  def create: UIO[ClientAuthentication]
}

object ClientAssertionService {

  def apply(
      clientId: ClientId,
      clientSigningKey: ClientSigningKey,
      authorizationServer: Issuer
  ): ClientAssertionService =
    LiveClientAssertionService(clientId, clientSigningKey, authorizationServer)

  val layer: URLayer[IntrospectionConfig & AccessTokenConfig, ClientAssertionService] =
    ZLayer {
      for {
        introspection     <- ZIO.service[IntrospectionConfig]
        accessTokenConfig <- ZIO.service[AccessTokenConfig]
      } yield ClientAssertionService(
        introspection.clientId,
        introspection.key,
        accessTokenConfig.issuer
      )
    }

  private final class LiveClientAssertionService(
      clientId: ClientId,
      key: ClientSigningKey,
      authorizationServer: Issuer
  ) extends ClientAssertionService {

    val create: UIO[ClientAuthentication] =
      for {
        now <- Clock.instant
        // Secure random numbers, unlike zio.Random
        id  <- ZIO.succeed(JwtId.assume(UUID.randomUUID.toString))
        jwt <- ZIO.succeed(
                 sign(
                   ClientAssertionClaims(
                     // IntrospectionConfig checked the client id for these two as well
                     iss = JwtIssuer.assume(clientId),
                     sub = Subject.assume(clientId),
                     aud = Audience(AudienceMember.assume(authorizationServer)),
                     exp = NumericDate(now.plusSeconds(LifetimeSeconds)),
                     iat = NumericDate(now),
                     jti = id
                   )
                 )
               )
        assertion <- ZIO.fromEither(ClientAssertion.either(jwt)).orDieWith(IllegalStateException(_))
      } yield ClientAuthentication(assertion)

    private def sign(clientAssertionClaims: ClientAssertionClaims): String = {
      val header = JWSHeader.Builder(key.algorithm).`type`(Type)
      key.keyId.foreach(id => header.keyID(id))
      val jws = JWSObject(header.build, Payload(clientAssertionClaims.toJson))
      jws.sign(key.signer)
      jws.serialize
    }

  }

  private val LifetimeSeconds = 60L

  private val Type = JOSEObjectType(JwtType.ClientAuthentication)

}
