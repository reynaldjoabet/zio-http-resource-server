package resourceserver.client.keys

import java.nio.charset.StandardCharsets.UTF_8
import java.text.ParseException

import scala.jdk.CollectionConverters.*

import zio.{IO, ZIO}

import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, JWKSet, KeyOperation, KeyUse, OctetKeyPair, RSAKey}
import resourceserver.infra.{CommonCallTimer, CommonHttpClient}
import resourceserver.model.jose.SignedJwt
import resourceserver.model.HttpsUrl

/**
  * Loads the keys of the authorization server from its `jwks_uri`.
  */
final class SigningKeyClient(httpClient: CommonHttpClient, uri: HttpsUrl) {

  import SigningKeyClient.*

  /**
    * The public keys that can sign a token here, at least one.
    */
  val load: IO[Failure, List[JWK]] =
    CommonCallTimer.timed(CommonCallTimer.Dependency.SigningKeys)(
      httpClient.get(uri).mapError(Failure.Unreachable(_)).flatMap { httpResponse =>
        httpResponse.status match {
          case 200    => ZIO.fromEither(read(String(httpResponse.body.toArray, UTF_8)))
          case status => ZIO.fail(Failure.Refused(status))
        }
      }
    )

}

object SigningKeyClient {

  enum Failure derives CanEqual {

    case Unreachable(cause: CommonHttpClient.Failure)
    case Refused(status: Int)

    /**
      * Not a JWK Set.
      */
    case Malformed

    /**
      * None of the keys is allowed by the FAPI 2.0 Security Profile, which is more likely a mistake
      * than a server without keys.
      */
    case NoUsableKey

  }

  object Failure {

    extension (failure: Failure) {

      /**
        * Whether it can go away by itself.
        */
      def isTemporary: Boolean = failure match {
        case Unreachable(_)          => true
        case Refused(status)         => status >= 500 || status == 429
        case Malformed | NoUsableKey => false
      }

    }

  }

  private[resourceserver] def read(json: String): Either[Failure, List[JWK]] =
    try {
      val usableKeys = JWKSet
        .parse(json)
        .getKeys
        .asScala
        .toList
        // null for a symmetric key, which has no public part
        .flatMap(key => Option(key.toPublicJWK))
        .filter(isUsable)
      Either.cond(usableKeys.nonEmpty, usableKeys, Failure.NoUsableKey)
    } catch { case _: ParseException => Left(Failure.Malformed) }

  private def isUsable(key: JWK): Boolean =
    Option(key.getKeyUse).forall(_.equals(KeyUse.SIGNATURE)) &&
      Option(key.getKeyOperations).forall(_.contains(KeyOperation.VERIFY)) && (key match {
        case rsa: RSAKey        => SignedJwt.hasAcceptedSize(rsa)
        case ec: ECKey          => ec.getCurve.equals(Curve.P_256)
        case pair: OctetKeyPair => pair.getCurve.equals(Curve.Ed25519)
        case _                  => false
      })

}
