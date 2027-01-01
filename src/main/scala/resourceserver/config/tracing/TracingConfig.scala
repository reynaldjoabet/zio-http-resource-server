package resourceserver.config.tracing

import zio.Config

import resourceserver.config.SettingReader
import resourceserver.model.tracing.{SamplePercent, TracedServiceName, TracesUrl}

/**
  * @param url
  *   the OTLP/HTTP address of an OpenTelemetry collector
  * @param samplePercent
  *   a starting value and not measured
  */
final case class TracingConfig(
    url: TracesUrl,
    samplePercent: SamplePercent = SamplePercent(5),
    serviceName: TracedServiceName = TracedServiceName("resource-server")
)

object TracingConfig {

  /**
    * None without `TRACES_URL`: then nothing is traced.
    */
  val config: Config[Option[TracingConfig]] =
    (SettingReader.text("TRACES_URL")(TracesUrl.either).optional ++
      SettingReader
        .number("TRACES_SAMPLE_PERCENT")(SamplePercent.either)
        .withDefault(SamplePercent(5)) ++
      SettingReader
        .text("TRACES_SERVICE_NAME")(TracedServiceName.either)
        .withDefault(TracedServiceName("resource-server")))
      .map((url, samplePercent, serviceName) =>
        url.map(TracingConfig(_, samplePercent, serviceName))
      )

}
