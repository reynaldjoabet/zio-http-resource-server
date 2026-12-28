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
    */
  def get(url: HttpsUrl): IO[Failure, Answer] =
    call(url, request(Method.GET, _), _.retry(closedConnection))

  /**
    * Never sent again, because the server may have acted on it already.
    *
    * @param form
    *   as `application/x-www-form-urlencoded`
    */
  def postForm(url: HttpsUrl, form: String): IO[Failure, Answer] =
    call(
      url,
      request(Method.POST, _)
        .copy(body = Body.fromString(form))
        .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`)),
      identity
    )

  private def request(method: Method, url: URL): Request =
    Request(method = method, url = url).addHeader(Header.Accept(MediaType.application.json))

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
            .map(Answer(response.status.code, _))
        )
      )
      .mapError(Failure.NoAnswer(_))
      .filterOrFail(_.body.size <= maxResponseBytes)(Failure.TooLarge)

}

object CommonHttpClient {

  final case class Answer(status: Int, body: Chunk[Byte])

  enum Failure derives CanEqual {

    case NoAnswer(cause: Throwable)
    case TimedOut
    case TooLarge

  }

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
    */
  def verifying(
      trustedCertificates: ClientSSLConfig = ClientSSLConfig.FromSystemTrustStore
  ): TaskLayer[Client] =
    (ZLayer.succeed(
      Client.Config.default
        .ssl(trustedCertificates)
        // Not a minimum of 0, with which closing the client can hang
        .copy(connectionPool = ConnectionPoolConfig.Dynamic(1, 64, 30.seconds))
        .connectionTimeout(5.seconds)
    ) ++ ZLayer.succeed(NettyConfig.defaultWithFastShutdown) ++ DnsResolver.default) >>> Client.live

}
