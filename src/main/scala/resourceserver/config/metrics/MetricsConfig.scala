package resourceserver.config.metrics

import zio.Config

import resourceserver.config.SettingReader
import resourceserver.model.{HostName, Port}

/**
  * Where the metrics are served. Not the address of the API, so that the proxy cannot reach them.
  */
final case class MetricsConfig(host: HostName, port: Port)

object MetricsConfig {

  /**
    * For a rule that is about the other settings too.
    */
  val PortSetting = "METRICS_PORT"

  val config: Config[MetricsConfig] =
    (SettingReader.text("METRICS_HOST")(HostName.either).withDefault(HostName("127.0.0.1")) ++
      SettingReader.number(PortSetting)(Port.either).withDefault(Port(9464)))
      .map(MetricsConfig(_, _))

}
