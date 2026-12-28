package resourceserver.infra

import java.io.IOException
import java.nio.channels.ClosedChannelException

import zio.*
import zio.http.{
  Body,
  Client,
  ClientSSLConfig,
  ConnectionPoolConfig,
  DnsResolver,
  Header,
  Headers,
  MediaType,
  Method,
  Request,
  URL
}
import zio.http.netty.NettyConfig

import resourceserver.model.{ByteLimit, HttpsUrl, PositiveDuration}
import io.netty.handler.codec.PrematureChannelClosureException

/**
  * Calls to other systems, each with a time limit and a limit on the size of the answer. It does
  * not follow redirects: one could lead away from the address in the configuration.
  *
  * @param client
  *   from [[CommonHttpClient.verifying]]. Not zio-http's `Client.default`, which accepts any
  *   certificate
  * @param timeout
  *   for the whole call, with its repetitions
  */
final class CommonHttpClient(
    client: Client,
    timeout: PositiveDuration,
    maxResponseBytes: ByteLimit
) {

  import CommonHttpClient.*

  /**
    * Sent again at most twice when the server closed the connection before it answered. Servers
    * close unused connections, sometimes just as one is used.
    *
    * @param headers
    *   credentials belong here and never in `url`, because addresses end up in logs
    */
  def get(url: HttpsUrl, headers: Headers = Headers.empty): IO[Failure, Answer] =
    call(url, request(Method.GET, _, headers), _.retry(closedConnection))

  /**
    * Never sent again, because the server may have acted on it already.
    *
    * @param form
    *   as `application/x-www-form-urlencoded`
    */
  def postForm(url: HttpsUrl, form: String): IO[Failure, Answer] =
    post(
      url,
      Body.fromString(form),
      Headers(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    )

  /**
    * Never sent again, as [[postForm]].
    *
    * @param headers
    *   with the `Content-Type` of the body
    */
  def post(url: HttpsUrl, body: Body, headers: Headers = Headers.empty): IO[Failure, Answer] =
    call(url, request(Method.POST, _, headers).copy(body = body), identity)

  /**
    * Sent again as [[get]] is, because doing it twice has the same result. Only for a server where
    * that is so.
    *
    * @param headers
    *   with the `Content-Type` of the body
    */
  def put(url: HttpsUrl, body: Body, headers: Headers = Headers.empty): IO[Failure, Answer] =
    call(url, request(Method.PUT, _, headers).copy(body = body), _.retry(closedConnection))

  /**
    * Sent again as [[put]] is.
    */
  def delete(url: HttpsUrl, headers: Headers = Headers.empty): IO[Failure, Answer] =
    call(url, request(Method.DELETE, _, headers), _.retry(closedConnection))

  private def request(method: Method, url: URL, headers: Headers): Request =
    Request(
      method = method,
      url = url,
      headers =
        if (headers.contains(Header.Accept.name)) headers
        else headers.addHeader(Header.Accept(MediaType.application.json))
    )

  private def call(
      url: HttpsUrl,
      build: URL => Request,
      repeated: IO[Failure, Answer] => IO[Failure, Answer]
  ): IO[Failure, Answer] =
    ZIO.fromEither(URL.decode(url)).mapError(Failure.NoAnswer(_)).flatMap { target =>
      repeated(sendOnce(build(target)))
        // Closing the connection must not hold up the time limit
        .disconnect
        .timeoutFail(Failure.TimedOut)(Duration.fromScala(timeout))
    }

  private def sendOnce(request: Request): IO[Failure, Answer] =
    ZIO
      .scoped(
        client(request).flatMap(response =>
          response.body.asStream
            // One byte more than allowed, to tell a full answer from one that is too long
            .take(maxResponseBytes.toLong + 1L)
            .runCollect
            .map(Answer(response.status.code, _, retryAfter(response.headers)))
        )
      )
      .mapError(Failure.NoAnswer(_))
      .filterOrFail(_.body.size <= maxResponseBytes)(Failure.TooLarge)

}

object CommonHttpClient {

  /**
    * @param retryAfter
    *   how long the server asks us to wait, if it says so in seconds. The other form of
    *   `Retry-After`, a date, is left out
    */
  final case class Answer(status: Int, body: Chunk[Byte], retryAfter: Option[Duration] = None)

  enum Failure derives CanEqual {

    case NoAnswer(cause: Throwable)
    case TimedOut
    case TooLarge

  }

  private def retryAfter(headers: Headers): Option[Duration] =
    headers
      .get("Retry-After")
      .flatMap(_.trim.toLongOption)
      .filter(_ >= 0L)
      .map(Duration.fromSeconds)

  private val closedConnection: Schedule[Any, Failure, Any] =
    Schedule.recurs(2).whileInput {
      case Failure.NoAnswer(cause) => isClosedConnection(cause)
      case _                       => false
    }

  private def isClosedConnection(cause: Throwable): Boolean = cause match {
    case _: (PrematureChannelClosureException | ClosedChannelException) => true
    case failure: IOException                                           =>
      Option(failure.getMessage).exists(message =>
        message.contains("Connection reset") || message.contains("Broken pipe")
      )
    case _ => false
  }

  /**
    * Checks that the certificate of the other side is trusted and names its host.
    *
    * @param trustedCertificates
    *   the certificates to trust: those of the JVM, or `FromCertFile` for a private authority.
    *   Never `ClientSSLConfig.Default`, which trusts all
    * @param outgoingAddresses
    *   `PublicOnly` or `PrivateNetworksAllowed` for a client whose addresses somebody else can
    *   choose, such as a user. Without a check for the addresses in our own configuration
    */
  def verifying(
      trustedCertificates: ClientSSLConfig = ClientSSLConfig.FromSystemTrustStore,
      outgoingAddresses: OutgoingAddresses = OutgoingAddresses.Unrestricted
  ): TaskLayer[Client] =
    (ZLayer.succeed(
      Client.Config.default
        .ssl(trustedCertificates)
        // Not a minimum of 0, with which closing the client can hang
        .copy(connectionPool = ConnectionPoolConfig.Dynamic(1, 64, 30.seconds))
        .connectionTimeout(5.seconds)
    ) ++ ZLayer.succeed(NettyConfig.defaultWithFastShutdown) ++
      OutgoingAddressResolver.layer(outgoingAddresses)) >>> Client.live

}
