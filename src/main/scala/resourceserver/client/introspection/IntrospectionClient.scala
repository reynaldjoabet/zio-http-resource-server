package resourceserver.client.introspection

import zio.{Duration, IO, UIO, ZIO}

import resourceserver.infra.{DependencyCallMetrics, HttpClient}
import resourceserver.model.{HttpsUrl, JsonReader, RawClaims}
import resourceserver.model.introspection.{
  ClientAuthentication,
  IntrospectionRequest,
  IntrospectionResponse,
  TokenTypeHint
}
import resourceserver.model.token.AccessToken

/**
  * Asks the authorization server about a token (RFC 7662).
  *
  * @param authenticate
  *   makes what proves who this API is, a new one for each request
  */
final class IntrospectionClient(
    httpClient: HttpClient,
    uri: HttpsUrl,
    authenticate: UIO[ClientAuthentication]
) {

  import IntrospectionClient.*

  /**
    * Asked once and not again, also after "too many requests": a client is waiting, and it can
    * repeat its own request.
    */
  def introspect(accessToken: AccessToken): IO[Failure, IntrospectionResponse] =
    DependencyCallMetrics.timed(DependencyCallMetrics.Dependency.Introspection)(for {
      clientAuthentication <- authenticate
      parameters            = IntrospectionRequest(accessToken, TokenTypeHint.AccessToken).parameters ++
                     clientAuthentication.parameters
      httpResponse          <- httpClient.postForm(uri, parameters.render).mapError(Failure.RequestFailed(_))
      introspectionResponse <- httpResponse.status match {
                                 case 200 =>
                                   val bodyBytes = httpResponse.body.toArray
                                   ZIO
                                     .fromEither(
                                       JsonReader
                                         .read[IntrospectionResponse](bodyBytes)
                                         .map(_.withRawClaims(RawClaims.of(bodyBytes)))
                                     )
                                     .mapError(Failure.Malformed(_))
                                 case 429 =>
                                   ZIO.fail(Failure.TooManyRequests(httpResponse.retryAfter))
                                 case status => ZIO.fail(Failure.UnexpectedStatus(status))
                               }
    } yield introspectionResponse)

}

object IntrospectionClient {

  enum Failure derives CanEqual {

    case RequestFailed(cause: HttpClient.Failure)
    case TooManyRequests(retryAfter: Option[Duration] = None)

    /**
      * For example 401, when the server does not accept our key.
      */
    case UnexpectedStatus(status: Int)

    /**
      * @param message
      *   what is wrong, without a part of the answer
      */
    case Malformed(message: String)

    /**
      * Whether the authorization server seems to be down for every token. The others can come from
      * one token, also a 500, and say nothing about the next.
      */
    def isOutage: Boolean = this match {
      case RequestFailed(HttpClient.Failure.TransportError(_) | HttpClient.Failure.TimedOut) => true
      case RequestFailed(HttpClient.Failure.TooLarge)                                        => false
      case UnexpectedStatus(status)                                                          => status == 502 || status == 503 || status == 504
      case TooManyRequests(_) | Malformed(_)                                                 => false
    }

  }

}
