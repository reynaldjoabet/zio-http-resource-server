package resourceserver.http.middleware

import scala.jdk.CollectionConverters.*

import zio.*
import zio.http.{handler, Method, Request, Response, Routes, Status}
import zio.test.*

import io.opentelemetry.api.common.AttributeKey
import io.opentelemetry.api.trace.StatusCode
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter
import io.opentelemetry.sdk.trace.`export`.SimpleSpanProcessor
import io.opentelemetry.sdk.trace.data.SpanData
import resourceserver.config.tracing.TracingConfig
import resourceserver.http.ApiRoutes
import resourceserver.infra.{DependencyCallMetrics, Tracing}
import resourceserver.model.tracing.{SamplePercent, TracesUrl}

object RequestTracingMiddlewareSpec extends ZIOSpecDefault {

  private given CanEqual[StatusCode, StatusCode] = CanEqual.derived

  private val sentTraceId = "4bf92f3577b34da6a3ce929d0e0e4736"

  /**
    * Sends the requests one after the other, and gives the spans that ended.
    */
  private def spansOf(routes: Routes[Any, Response], percent: SamplePercent = SamplePercent(100))(
      requests: Request*
  ): UIO[List[SpanData]] =
    ZIO.scoped {
      for {
        exporter <- ZIO.succeed(InMemorySpanExporter.create())
        tracing  <- Tracing.withProcessor(
                     TracingConfig(TracesUrl("http://unused/v1/traces"), percent),
                     SimpleSpanProcessor.create(exporter)
                   )
        traced = RequestTracingMiddleware.withTraces(tracing)(ApiRoutes.public(routes)).routes
        _     <- ZIO.foreachDiscard(requests)(request => ZIO.scoped(traced.runZIO(request)).exit)
        spans <- ZIO.succeed(exporter.getFinishedSpanItems.asScala.toList)
      } yield spans
    }

  private def text(span: SpanData, name: String): Option[String] =
    Option(span.getAttributes.get(AttributeKey.stringKey(name)))

  private def status(span: SpanData): Option[Long] =
    Option(span.getAttributes.get(AttributeKey.longKey("http.response.status_code"))).map(_.toLong)

  private def oneRoute(work: IO[Response, Response]): Routes[Any, Response] =
    Routes(
      Method.GET / "accounts" / zio.http.string("id") -> handler((_: String, _: Request) => work)
    )

  def spec = suite("RequestTracingMiddleware")(
    test("names a span by the pattern of the route, without what the client sent") {
      spansOf(oneRoute(ZIO.succeed(Response.ok)))(
        Request.get("/accounts/secret-id?q=secret-query").addHeader("X-Other", "secret-header")
      ).map { spans =>
        val span = spans.head
        assertTrue(
          spans.sizeIs == 1,
          span.getName == "GET /accounts/{id}",
          text(span, "http.route").contains("/accounts/{id}"),
          status(span).contains(200L),
          span.getResource.getAttribute(
            AttributeKey.stringKey("service.name")
          ) == "resource-server",
          !span.toString.contains("secret")
        )
      }
    },
    test("has the calls to other systems inside the request, also those of a forked fiber") {
      val call = DependencyCallMetrics.timed(DependencyCallMetrics.Dependency.Database)(ZIO.unit)
      spansOf(
        oneRoute(
          (call *> Tracing.span("forked")(ZIO.unit).fork.flatMap(_.join) *> call)
            .as(Response.ok)
        )
      )(Request.get("/accounts/1")).map { spans =>
        val request = spans.filter(_.getName == "GET /accounts/{id}").head
        val parts   = spans.filterNot(_ eq request)
        assertTrue(
          parts.map(_.getName) == List("database", "forked", "database"),
          parts.forall(_.getParentSpanId == request.getSpanId),
          parts.forall(_.getTraceId == request.getTraceId)
        )
      }
    },
    test("records what went wrong, and never the message of a failure") {
      def lastSpan(work: IO[Response, Response]) =
        spansOf(oneRoute(work))(Request.get("/accounts/1")).map(_.last)
      for {
        refused   <- lastSpan(ZIO.fail(Response.status(Status.Unauthorized)))
        internal  <- lastSpan(ZIO.succeed(Response.status(Status.InternalServerError)))
        crashed   <- lastSpan(ZIO.die(RuntimeException("secret")))
        cancelled <- lastSpan(ZIO.interrupt)
        part      <- spansOf(
                  oneRoute(Tracing.span("part")(ZIO.die(RuntimeException("secret"))))
                )(Request.get("/accounts/1")).map(_.head)
      } yield assertTrue(
        status(refused).contains(401L),
        refused.getStatus.getStatusCode == StatusCode.UNSET,
        internal.getStatus.getStatusCode == StatusCode.ERROR,
        text(crashed, "error.type").contains("failed"),
        text(cancelled, "error.type").contains("cancelled"),
        part.getName == "part",
        text(part, "error.type").contains("failed"),
        !crashed.toString.contains("secret"),
        !part.toString.contains("secret")
      )
    } @@ TestAspect.silentLogging,
    test("only refers to the trace that a client sends, and ignores one that is wrong") {
      val routes  = oneRoute(ZIO.succeed(Response.ok))
      val request = Request.get("/accounts/1")
      spansOf(routes)(
        request.addHeader("traceparent", s"00-$sentTraceId-00f067aa0ba902b7-01"),
        request.addHeader("traceparent", "nonsense")
      ).map { spans =>
        val List(linked, unlinked) = spans.runtimeChecked
        assertTrue(
          linked.getTraceId != sentTraceId,
          linked.getLinks.asScala.map(_.getSpanContext.getTraceId).toList == List(sentTraceId),
          unlinked.getLinks.isEmpty
        )
      }
    },
    test("a client cannot decide that its requests are traced") {
      // The lowest id there is, which a sampler that took it over would always choose
      val request = Request
        .get("/accounts/1")
        .addHeader("traceparent", "00-00000000000000000000000000000001-00f067aa0ba902b7-01")
      spansOf(oneRoute(ZIO.succeed(Response.ok)), SamplePercent(1))(List.fill(300)(request)*)
        // 3 are expected. The chance of more than 30 is practically none
        .map(spans => assertTrue(spans.sizeIs <= 30))
    },
    test("puts the id of the trace in the log lines of the request") {
      for {
        spans <- spansOf(oneRoute(ZIO.logInfo("traced line").as(Response.ok)))(
                   Request.get("/accounts/1")
                 )
        lines <- ZTestLogger.logOutput
      } yield assertTrue(
        lines
          .filter(_.message() == "traced line")
          .map(_.annotations.get("traceId")) == Chunk(Some(spans.head.getTraceId))
      )
    },
    test("outside of a traced request a span only runs the work") {
      Tracing.span("alone")(ZIO.succeed(1)).map(result => assertTrue(result == 1))
    }
  ) @@ TestAspect.timeout(30.seconds)

}
