package resourceserver.config

import java.util.Locale

import zio.{Config, LogLevel}

/**
  * Reads `LOG_LEVEL` for both configuration validation at startup and logger bootstrap before
  * configuration is loaded.
  */
object LogLevelConfig {

  private val Setting = "LOG_LEVEL"

  private val levels = Map(
    "debug" -> LogLevel.Debug,
    "info"  -> LogLevel.Info,
    "warn"  -> LogLevel.Warning,
    "error" -> LogLevel.Error
  )

  private def parse(value: String): Option[LogLevel] = levels.get(value.toLowerCase(Locale.ROOT))

  val config: Config[LogLevel] =
    SettingReader
      .text(Setting)(value => parse(value).toRight("Should be one of: debug, info, warn, error"))
      .withDefault(LogLevel.Info)

  def bootstrapLevel(environment: Map[String, String]): LogLevel =
    environment.get(Setting).flatMap(parse).getOrElse(LogLevel.Info)

}
