package resourceserver.http

import zio.{UIO, ZIO}
import zio.http.{Header, Headers}

import resourceserver.model.RequestId

/**
  * Uses the same fiber-local annotation as request logging. Never use it for authorization.
  */
object RequestIds {

  private[http] val HeaderName = "X-Request-Id"
  private[http] val Annotation = "requestId"

  def current: UIO[Option[RequestId]] =
    ZIO.logAnnotations.map(_.get(Annotation).flatMap(value => RequestId.either(value).toOption))

  /**
    * Call only for a trusted destination. Outside a request the supplied headers are unchanged.
    */
  def forDownstream(headers: Headers = Headers.empty): UIO[Headers] =
    current.map(_.fold(headers)(id => withId(headers, id)))

  private[http] def withId(headers: Headers, id: RequestId): Headers = {
    val other = if (headers.contains(HeaderName)) headers.removeHeader(HeaderName) else headers
    other.addHeader(Header.Custom(HeaderName, id))
  }

}
