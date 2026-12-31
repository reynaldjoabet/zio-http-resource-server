package resourceserver.http.middleware

import zio.*
import zio.http.{Body, Handler, Request, Response}
import zio.metrics.Metric
import zio.stream.ZStream

import resourceserver.http.error.{ApiError, ApiErrorMetrics}
import resourceserver.http.ApiRoutes
import resourceserver.model.ByteLimit

/**
  * Sends large answers in small pieces, each after the client has taken the one before, and limits
  * how many bytes of them wait at the same moment.
  *
  * zio-http (3.12.1) gives the network a finished answer as a whole, which copies it outside the
  * heap until the client has read it. Without this, a few clients that ask for large answers and
  * never read them take all the memory of the server.
  *
  * While an answer is sent, zio-http reads nothing from the client. So the idle timeout of the
  * server ends every answer that takes longer than it, also when the client goes on sending.
  *
  * @param unsentBytes
  *   bytes of large answers that are not sent yet
  */
final class LargeResponseMiddleware private (unsentBytes: Ref[Long], limit: ByteLimit) {

  import LargeResponseMiddleware.*

  def withResponseBufferLimit(routes: ApiRoutes): ApiRoutes =
    routes.transform(
      _.transform(handler =>
        Handler.scoped(
          Handler.fromFunctionZIO[Request](request =>
            handler(request).foldZIO(streamInChunks, streamInChunks)
          )
        )
      )
    )

  /**
    * The scope of a request ends when its answer is sent, or cannot be sent any more. An answer
    * without a place is refused, and its body is let go.
    */
  private def streamInChunks(response: Response): URIO[Scope, Response] =
    if (!isLargeBufferedResponse(response)) ZIO.succeed(response)
    else
      response.body.asChunk.orDie.flatMap { bytes =>
        ZIO
          .acquireRelease(tryReserve(bytes.size))(reserved =>
            (unsentBytes.update(_ - bytes.size) *> unsentBytesGauge
              .incrementBy(-bytes.size.toDouble))
              .when(reserved)
          )
          .flatMap { reserved =>
            if (reserved) ZIO.succeed(response.copy(body = toChunkedBody(response.body, bytes)))
            else {
              val overloaded = ApiError.Overloaded(ApiError.OverloadReason.UnsentBytes)
              ApiErrorMetrics.count(overloaded).as(overloaded.response)
            }
          }
      }

  private def tryReserve(bytes: Int): UIO[Boolean] =
    unsentBytes
      .modify(reservedBytes =>
        if (reservedBytes + bytes <= limit) (true, reservedBytes + bytes)
        else (false, reservedBytes)
      )
      .flatMap(reserved => unsentBytesGauge.incrementBy(bytes.toDouble).when(reserved).as(reserved))

}

object LargeResponseMiddleware {

  // What waits outside the heap for each client. A smaller answer is sent at once and not counted
  private val ChunkSizeBytes = 64 * 1024

  private val unsentBytesGauge = Metric.gauge(
    "http_unsent_response_bytes",
    "Bytes of large API answers currently waiting in memory to be sent to clients"
  )

  private val maxUnsentBytesGauge = Metric.gauge(
    "http_unsent_response_bytes_max",
    "Maximum bytes of large API answers allowed to wait in memory at once"
  )

  /**
    * Whether an answer is sent in pieces, so that sending it can take a while. An application can
    * keep the place of a user until then, with a finalizer in the scope of the request.
    */
  def isLargeBufferedResponse(response: Response): Boolean =
    response.body.isComplete && response.body.knownContentLength.exists(_ > ChunkSizeBytes)

  def make(byteLimit: ByteLimit): UIO[LargeResponseMiddleware] =
    maxUnsentBytesGauge.set(byteLimit.toDouble) *>
      Ref.make(0L).map(LargeResponseMiddleware(_, byteLimit))

  private def toChunkedBody(body: Body, bytes: Chunk[Byte]): Body = {
    val stream = ZStream.unfoldChunk(0)(offset =>
      Option.when(offset < bytes.size)(
        (bytes.slice(offset, offset + ChunkSizeBytes), offset + ChunkSizeBytes)
      )
    )
    val streamedBody = Body.fromStream(stream, bytes.size.toLong)
    body.contentType.fold(streamedBody)(streamedBody.contentType)
  }

}
