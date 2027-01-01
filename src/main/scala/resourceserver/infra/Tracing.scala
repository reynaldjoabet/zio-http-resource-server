package resourceserver.infra

import java.util.concurrent.TimeUnit.MILLISECONDS
import java.util.logging.Logger as JavaLogger

import zio.*

import io.opentelemetry.api.common.AttributeKey
import io.opentelemetry.api.trace.{Span, SpanContext, SpanKind, StatusCode, Tracer}
import io.opentelemetry.context.Context
import io.opentelemetry.exporter.otlp.http.trace.OtlpHttpSpanExporter
import io.opentelemetry.sdk.resources.Resource
import io.opentelemetry.sdk.trace.`export`.BatchSpanProcessor
import io.opentelemetry.sdk.trace.{SdkTracerProvider, SpanProcessor}
import io.opentelemetry.sdk.trace.samplers.Sampler
import org.slf4j.bridge.SLF4JBridgeHandler
import resourceserver.config.tracing.TracingConfig

/**
  * Traces of OpenTelemetry: how long each part of a request took.
  *
  * With the Java SDK, because the library for ZIO has no stable version yet (4.0.0-RC15). A span
  * never holds the message of a failure, a token or anything else that a client sent.
  */
final class Tracing private (tracer: Tracer) {

  /**
    * The trace of one request, which every [[Tracing.span]] inside the work belongs to. Its log
    * lines have the `traceId`. Requests that are not chosen cost next to nothing.
    *
    * @param sentContext
    *   the trace that the sender says the request belongs to. The new one only refers to it: the
    *   sender could otherwise decide that each of its requests is traced
    * @param describe
    *   what to record at the end
    */
  def trace[R, E, A](
      name: String,
      attributes: List[(AttributeKey[String], String)],
      sentContext: SpanContext
  )(describe: (Span, Exit[E, A]) => Unit)(work: ZIO[R, E, A]): ZIO[R, E, A] =
    ZIO.suspendSucceed {
      val builder =
        tracer.spanBuilder(name).setNoParent().setSpanKind(SpanKind.SERVER)
      attributes.foreach((key, value) => builder.setAttribute(key, value))
      if (sentContext.isValid) { val _ = builder.addLink(sentContext) }
      Tracing.record(tracer, builder.startSpan())(describe)(span =>
        if (span.isRecording) ZIO.logAnnotate("traceId", span.getSpanContext.getTraceId)(work)
        else work
      )
    }

}

object Tracing {

  private final case class ActiveSpan(tracer: Tracer, span: Span)

  // As the log annotations of ZIO, so that a part of a request can be traced without giving the tracer to every class.
  // Made once for the program, outside of any effect
  private val activeSpan: FiberRef[Option[ActiveSpan]] =
    Unsafe.unsafe(implicit unsafe => FiberRef.unsafe.make(Option.empty[ActiveSpan]))

  // Less than the 3 seconds that the whole cleanup has, see ShutdownConfig
  private val ShutdownTime: Duration = 1.second
  private val ExportTimeout          = 5.seconds

  // The SDK logs with java.util.logging. Kept here, because Java forgets a logger that nobody holds
  private val sdkLogger = JavaLogger.getLogger("io.opentelemetry")

  /**
    * A part of the request that is traced now, such as a call to another system. Without one it
    * only runs the work.
    */
  def span[R, E, A](name: String)(work: ZIO[R, E, A]): ZIO[R, E, A] =
    activeSpan.get.flatMap {
      case None                             => work
      case Some(ActiveSpan(tracer, parent)) =>
        ZIO.suspendSucceed {
          val span = tracer
            .spanBuilder(name)
            .setParent(Context.root().`with`(parent))
            .setSpanKind(SpanKind.CLIENT)
            .startSpan()
          record(tracer, span)((span, exit: Exit[E, A]) => describeFailure(span, exit))(_ => work)
        }
    }

  private def describeFailure(span: Span, exit: Exit[Any, Any]): Unit = exit match {
    case Exit.Success(_)     => ()
    case Exit.Failure(cause) =>
      val _ = span
        .setStatus(StatusCode.ERROR)
        .setAttribute("error.type", if (cause.isInterruptedOnly) "cancelled" else "failed")
  }

  /**
    * The span ends with the work, in whatever way that ends.
    */
  private def record[R, E, A](tracer: Tracer, started: => Span)(
      describe: (Span, Exit[E, A]) => Unit
  )(work: Span => ZIO[R, E, A]): ZIO[R, E, A] =
    ZIO.acquireReleaseExitWith(ZIO.succeed(started))((span: Span, exit: Exit[E, A]) =>
      ZIO.succeed {
        if (span.isRecording) describe(span, exit)
        span.end()
      }
    )(span =>
      activeSpan.locally(Option.when(span.isRecording)(ActiveSpan(tracer, span)))(work(span))
    )

  /**
    * Sends the traces in the background. When the collector cannot be reached they are lost, and an
    * error is logged: requests never wait for it.
    */
  def scoped(tracingConfig: TracingConfig): ZIO[Scope, Throwable, Tracing] =
    ZIO
      .attempt {
        if (!sdkLogger.getHandlers.exists(_.isInstanceOf[SLF4JBridgeHandler])) {
          sdkLogger.setUseParentHandlers(false)
          sdkLogger.addHandler(SLF4JBridgeHandler())
        }
        // Its queue has room for 2048 spans. When that is full, new spans are dropped
        BatchSpanProcessor
          .builder(
            OtlpHttpSpanExporter
              .builder()
              .setEndpoint(tracingConfig.url)
              .setTimeout(ExportTimeout.toMillis, MILLISECONDS)
              .build()
          )
          .setExporterTimeout(ExportTimeout.toMillis, MILLISECONDS)
          .build()
      }
      .flatMap(withProcessor(tracingConfig, _))

  private[resourceserver] def withProcessor(
      tracingConfig: TracingConfig,
      spanProcessor: SpanProcessor
  ): URIO[Scope, Tracing] =
    ZIO
      .acquireRelease(
        ZIO.succeed(
          SdkTracerProvider
            .builder()
            .setResource(
              Resource.getDefault.toBuilder.put("service.name", tracingConfig.serviceName).build()
            )
            .setSampler(Sampler.traceIdRatioBased(tracingConfig.samplePercent.ratio))
            .addSpanProcessor(spanProcessor)
            .build()
        )
      )(provider =>
        // Sends what is left
        ZIO.succeedBlocking {
          val _ = provider.shutdown().join(ShutdownTime.toMillis, MILLISECONDS)
        }
      )
      .map(provider => Tracing(provider.get("resourceserver")))

}
