package resourceserver.client.introspection

import zio.{IO, UIO, ZIO}

import resourceserver.infra.{CommonCallTimer, CommonHttpClient}
import resourceserver.model.{HttpsUrl, JsonReader}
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
    httpClient: CommonHttpClient,
    uri: HttpsUrl,
    authenticate: UIO[ClientAuthentication]
) {

  import IntrospectionClient.*

  /**
    * Asked once and not again, also after "too many requests": a client is waiting, and it can
    * repeat its own request.
    */
  def introspect(accessToken: AccessToken): IO[Failure, IntrospectionResponse] =
    CommonCallTimer.timed(CommonCallTimer.Dependency.Introspection)(for {
      clientAuthentication <- authenticate
      parameters            = IntrospectionRequest(accessToken, TokenTypeHint.AccessToken).parameters ++
                     clientAuthentication.parameters
      answer                     <- httpClient.postForm(uri, parameters.render).mapError(Failure.Unreachable(_))
      foundIntrospectionResponse <- answer.status match {
                                      case 200 =>
                                        ZIO
                                          .fromEither(
                                            JsonReader
                                              .read[IntrospectionResponse](answer.body.toArray)
                                          )
                                          .mapError(Failure.Malformed(_))
                                      case 429    => ZIO.fail(Failure.TooManyRequests)
                                      case status => ZIO.fail(Failure.Refused(status))
                                    }
    } yield foundIntrospectionResponse)

}

object IntrospectionClient {

  enum Failure derives CanEqual {

    case Unreachable(cause: CommonHttpClient.Failure)
    case TooManyRequests

    /**
      * For example 401, when the server does not accept our key.
      */
    case Refused(status: Int)

    /**
      * @param message
      *   what is wrong, without a part of the answer
      */
    case Malformed(message: String)

  }

}
