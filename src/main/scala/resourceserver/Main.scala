package resourceserver

import zio.*
import zio.logging.{consoleJsonLogger, ConsoleLoggerConfig, LogFilter, LogFormat}
import zio.logging.slf4j.bridge.Slf4jBridge

import resourceserver.config.{ServerConfig, SettingReader, ShutdownLimit}
import resourceserver.infra.LogContext

/**
  * Reads the configuration from the environment, checks all of it, and starts the server.
  */
object Main extends ZIOAppDefault {

  private val logFilter = LogFilter.LogLevelByNameConfig(LogLevel.Info)

  /**
    * One JSON object for each line, also for the libraries.
    */
  override val bootstrap: ZLayer[ZIOAppArgs, Any, Any] =
    Runtime.removeDefaultLoggers >>>
      (consoleJsonLogger(
        ConsoleLoggerConfig(LogFormat.default + LogFormat.allAnnotations, logFilter)
      ) >+>
        Slf4jBridge.init(logFilter.toFilter))

  override def gracefulShutdownTimeout: Duration = ShutdownLimit.from(sys.env)

  def run: ZIO[Any, Any, Any] =
    ServerConfig
      .load(ConfigProvider.fromEnv())
      .foldZIO(
        error => ZIO.foreachDiscard(SettingReader.problems(error))(report) *> stop,
        config =>
          ResourceServer
            .run(config)
            .catchAll(failure =>
              (ZIO.logErrorCause("The server did not start", Cause.fail(failure.reason)) @@
                LogContext.kv("part" -> failure.part)) *> stop
            )
      )

  private def report(name: String, problem: String): UIO[Unit] =
    ZIO.logError("Setting refused") @@ LogContext.kv("setting" -> name, "problem" -> problem)

  private val stop = exit(ExitCode.failure)

}
