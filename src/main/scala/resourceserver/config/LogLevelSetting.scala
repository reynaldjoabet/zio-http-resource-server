package resourceserver.config

import java.util.Locale

import zio.{Config, LogLevel}

/**
  * Reads `LOG_LEVEL` for both configuration validation at startup and logger bootstrap before
  * configuration is loaded.
  */
object LogLevelSetting {

  private val Setting = "LOG_LEVEL"

  val config: Config[LogLevel] =
    SettingReader
      .oneOf(Setting)(
        "debug" -> LogLevel.Debug,
        "info"  -> LogLevel.Info,
        "warn"  -> LogLevel.Warning,
        "error" -> LogLevel.Error
      )
      .withDefault(LogLevel.Info)

  def from(environment: Map[String, String]): LogLevel =
    environment.get(Setting).map(_.toLowerCase(Locale.ROOT)) match {
      case Some("debug") => LogLevel.Debug
      case Some("warn")  => LogLevel.Warning
      case Some("error") => LogLevel.Error
      case _             => LogLevel.Info
    }

}
