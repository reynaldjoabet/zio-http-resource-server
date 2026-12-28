package resourceserver.http.middleware

import zio.*
import zio.http.{Handler, Middleware, Response, Routes}

import resourceserver.http.error.{ApiError, RefusalCounter}
import resourceserver.model.ConcurrentRequestLimit

/**
  * Works on a limited number of requests at the same moment. One more is refused at once and does
  * not wait: behind a queue, most answers would come after the client has given up.
  *
  * The server reads the whole body before a request gets here, so slow clients take no places.
  */
final class RequestLimitMiddleware private (active: Ref[Int], limit: ConcurrentRequestLimit) {

  val limitConcurrency: Middleware[Any] = new Middleware[Any] {
    def apply[Env1 <: Any, Err](routes: Routes[Env1, Err]): Routes[Env1, Err] =
      routes.transform[Env1](handler =>
        Handler.scoped(Handler.fromFunctionZIO(request => withPlace(handler(request))))
      )
  }

  /**
    * The place is given back when the work ends in any way.
    */
  private def withPlace[R](work: ZIO[R, Response, Response]): ZIO[R, Response, Response] =
    ZIO.acquireReleaseWith(tryEnter)(entered => active.update(_ - 1).when(entered)) { entered =>
      if (entered) work
      else RefusalCounter.count(ApiError.Busy).as(ApiError.Busy.response)
    }

  private val tryEnter: UIO[Boolean] =
    active.modify(count => if (count < limit) (true, count + 1) else (false, count))

}

object RequestLimitMiddleware {

  def make(concurrentRequestLimit: ConcurrentRequestLimit): UIO[RequestLimitMiddleware] =
    Ref.make(0).map(new RequestLimitMiddleware(_, concurrentRequestLimit))

}
