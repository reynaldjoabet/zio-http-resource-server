package resourceserver.http.metrics

import zio.*
import zio.http.{handler, Body, Header, Headers, Method, Response, Routes, Server}
import zio.http.netty.NettyConfig
import zio.metrics.connectors.{prometheus, MetricsConfig as PublisherConfig}
import zio.metrics.connectors.prometheus.PrometheusPublisher
import zio.metrics.jvm.DefaultJvmMetrics

import resourceserver.config.metrics.MetricsConfig
import resourceserver.infra.LogContext
import resourceserver.model.Port

/**
  * Answers `GET /metrics` for Prometheus, on a port of its own. It has no login, so only Prometheus
  * should reach that port.
  */
object MetricsServer {

  // How old the numbers in an answer can be
  private val PublishInterval: Duration = 1.second
  private val IdleTimeout: Duration     = 30.seconds

  private val ContentType = "text/plain; version=0.0.4; charset=utf-8"

  /**
    * Runs until the scope closes. Open it before the API and close it after, so that the metrics
    * can also be read while the API drains. The numbers of the JVM are collected as well.
    *
    * @return
    *   the port: the one that the system chose, if the setting is 0
    */
  def start(metricsConfig: MetricsConfig): ZIO[Scope, Throwable, Port] =
    for {
      _         <- DefaultJvmMetrics.liveV2.build
      publisher <- publisherLayer.build.map(_.get[PrometheusPublisher])
      server    <- serverLayer(metricsConfig).build
      // zio-http dies when the port is taken. As a failure, the log says which server it was
      port <-
        Server.install(routes(publisher.get)).catchAllDefect(ZIO.fail(_)).provideEnvironment(server)
      _ <- ZIO.logInfo("Metrics server listening") @@ LogContext.details("port" -> port)
    } yield Port.assume(port)

  private val publisherLayer: ULayer[PrometheusPublisher] =
    ZLayer.make[PrometheusPublisher & Unit](
      ZLayer.succeed(PublisherConfig(PublishInterval)),
      prometheus.publisherLayer,
      prometheus.prometheusLayer
    )

  private def serverLayer(metricsConfig: MetricsConfig): TaskLayer[Server] =
    (ZLayer.succeed(
      Server.Config.default
        .binding(metricsConfig.host, metricsConfig.port)
        .idleTimeout(IdleTimeout)
        .gracefulShutdownTimeout(1.second)
    ) ++ ZLayer.succeed(NettyConfig.defaultWithFastShutdown.maxThreads(1))) >>> Server.customized

  private def routes(metrics: UIO[String]): Routes[Any, Response] = Routes(
    Method.GET / "metrics" -> handler(
      metrics.map(text =>
        Response(
          headers = Headers(Header.Custom("Content-Type", ContentType)),
          // The format wants the last line to end as well, and the library leaves that out
          body = Body.fromString(s"$text\n")
        )
      )
    )
  )

}
