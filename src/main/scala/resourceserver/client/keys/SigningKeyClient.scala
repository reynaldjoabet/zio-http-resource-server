package resourceserver.client.keys

import java.nio.charset.StandardCharsets.UTF_8
import java.text.ParseException

import scala.jdk.CollectionConverters.*

import zio.{IO, ZIO}

import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, JWKSet, KeyOperation, KeyUse, OctetKeyPair, RSAKey}
import resourceserver.infra.{DependencyCallMetrics, HttpClient}
import resourceserver.model.jose.{SignatureAlgorithms, SignedJwt}
import resourceserver.model.HttpsUrl

/**
  * Loads the keys of the authorization server from its `jwks_uri`.
  *
  * @param algorithms
  *   those that access tokens may be signed with. Keys for others are left out
  */
final class SigningKeyClient(
    httpClient: HttpClient,
    uri: HttpsUrl,
    algorithms: SignatureAlgorithms
) {

  import SigningKeyClient.*

  /**
    * The public keys that can sign a token here, at least one.
    */
  val load: IO[Failure, List[JWK]] =
    DependencyCallMetrics.timed(DependencyCallMetrics.Dependency.SigningKeys)(
      httpClient.get(uri).mapError(Failure.RequestFailed(_)).flatMap { httpResponse =>
        httpResponse.status match {
          case 200    => ZIO.fromEither(read(String(httpResponse.body.toArray, UTF_8), algorithms))
          case status => ZIO.fail(Failure.UnexpectedStatus(status))
        }
      }
    )

}

object SigningKeyClient {

  enum Failure derives CanEqual {

    case RequestFailed(cause: HttpClient.Failure)
    case UnexpectedStatus(status: Int)

    /**
      * Not a JWK Set.
      */
    case Malformed

    /**
      * None of the keys is for an algorithm that is accepted here, which is more likely a mistake
      * than a server without keys.
      */
    case NoUsableKey

  }

  object Failure {

    extension (failure: Failure) {

      /**
        * Whether it can go away by itself. A document that is too large stays too large.
        */
      def isRetryable: Boolean = failure match {
        case RequestFailed(HttpClient.Failure.TooLarge) => false
        case RequestFailed(_)                           => true
        case UnexpectedStatus(status)                   => status >= 500 || status == 429
        case Malformed | NoUsableKey                    => false
      }

    }

  }

  private[resourceserver] def read(
      json: String,
      algorithms: SignatureAlgorithms = SignatureAlgorithms.Fapi2
  ): Either[Failure, List[JWK]] =
    try {
      val usableKeys = JWKSet
        .parse(json)
        .getKeys
        .asScala
        .toList
        // null for a symmetric key, which has no public part
        .flatMap(key => Option(key.toPublicJWK))
        .filter(key => algorithms.canUse(key) && isUsable(key))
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
