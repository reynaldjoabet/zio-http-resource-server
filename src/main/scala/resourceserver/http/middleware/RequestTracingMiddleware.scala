package resourceserver.http.middleware

import zio.http.{Handler, Request, Response, Routes}
import zio.Exit

import io.opentelemetry.api.common.AttributeKey
import io.opentelemetry.api.trace.{Span, SpanContext, StatusCode}
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator
import io.opentelemetry.context.propagation.TextMapGetter
import io.opentelemetry.context.Context
import resourceserver.http.ApiRoutes
import resourceserver.infra.Tracing

/**
  * Traces the requests, with the names that OpenTelemetry gives for HTTP. The name is the pattern
  * of the route, such as `GET /accounts/{id}`: the path can hold something that is not for traces.
  */
object RequestTracingMiddleware {

  private val Method = AttributeKey.stringKey("http.request.method")
  private val Route  = AttributeKey.stringKey("http.route")

  def withTraces(tracing: Tracing)(apiRoutes: ApiRoutes): ApiRoutes =
    apiRoutes.transform(routes =>
      Routes.fromIterable(routes.routes.map { route =>
        // Also the method of the pattern, because a client can send any word as a method
        val method = route.routePattern.method.render
        val path   = route.routePattern.pathCodec.render
        route.transform(handler =>
          Handler.scoped(
            Handler.fromFunctionZIO[Request](request =>
              tracing.trace(
                s"$method $path",
                List(Method -> method, Route -> path),
                sentContext(request)
              )(describe)(handler(request))
            )
          )
        )
      })
    )

  private def describe(span: Span, exit: Exit[Response, Response]): Unit = exit match {
    case Exit.Success(response) => describeStatus(span, response)
    case Exit.Failure(cause)    =>
      cause.failureOption match {
        case Some(response) => describeStatus(span, response)
        case None           =>
          val _ = span
            .setStatus(StatusCode.ERROR)
            .setAttribute("error.type", if (cause.isInterruptedOnly) "cancelled" else "failed")
      }
  }

  private def describeStatus(span: Span, response: Response): Unit = {
    val _ = span.setAttribute("http.response.status_code", response.status.code.toLong)
    if (response.status.code >= 500) { val _ = span.setStatus(StatusCode.ERROR) }
  }

  private val headers: TextMapGetter[Request] = new TextMapGetter[Request] {
    override def keys(request: Request): java.lang.Iterable[String] =
      java.util.List.of("traceparent")

    override def get(request: Request | Null, name: String): String | Null =
      Option(request).flatMap(_.headers.get(name)).orNull
  }

  /**
    * From the header `traceparent` (W3C Trace Context). Not valid when it is missing or wrong.
    */
  private def sentContext(request: Request): SpanContext =
    Span
      .fromContext(
        W3CTraceContextPropagator.getInstance().extract(Context.root(), request, headers)
      )
      .getSpanContext

}
