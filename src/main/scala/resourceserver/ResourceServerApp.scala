package resourceserver

import scala.annotation.unused

import zio.*
import zio.logging.{consoleJsonLogger, ConsoleLoggerConfig, LogFilter, LogFormat}
import zio.logging.slf4j.bridge.Slf4jBridge

import resourceserver.config.{ServerConfig, SettingReader, ShutdownLimit}
import resourceserver.http.ApiDefinition
import resourceserver.infra.{CommonDatabase, LogContext}
import resourceserver.model.error.StartupFailure

/**
  * The main class of an application: reads its settings from the environment, checks all of them,
  * and serves its API until the process is stopped.
  *
  * {{{
  * object Main extends ResourceServerApp[ServerConfig](ServerConfig.config, identity) {
  *   def api(config: ServerConfig, database: Option[CommonDatabase]) = ZIO.succeed(...)
  * }
  * }}}
  *
  * @param config
  *   the settings of the application together with [[ServerConfig.config]], so that every mistake
  *   is reported at once
  * @param serverConfig
  *   the part for the server
  */
abstract class ResourceServerApp[C](config: Config[C], serverConfig: C => ServerConfig)
    extends ZIOAppDefault {

  /**
    * Runs once, before the server listens, and a failure stops the start. The scope closes after
    * the last request and before the database, so background work can start in it.
    *
    * @param database
    *   the connections that the server uses too. None with `PROOF_STORE=memory`
    */
  def api(
      config: C,
      database: Option[CommonDatabase]
  ): ZIO[Scope, Throwable, ApiDefinition]

  /**
    * Runs once the settings are accepted, before the server opens its database and looks for its
    * tables. A failure stops the start. Does nothing unless an application overrides it.
    */
  def beforeStart(@unused config: C): Task[Unit] = ZIO.unit

  /**
    * One JSON object for each line, also for the libraries.
    */
  override val bootstrap: ZLayer[ZIOAppArgs, Any, Any] = {
    val filter = LogFilter.LogLevelByNameConfig(LogLevel.Info)
    Runtime.removeDefaultLoggers >>>
      (consoleJsonLogger(
        ConsoleLoggerConfig(LogFormat.default + LogFormat.allAnnotations, filter)
      ) >+>
        Slf4jBridge.init(filter.toFilter))
  }

  override def gracefulShutdownTimeout: Duration = ShutdownLimit.from(sys.env)

  final def run: ZIO[Any, Any, Any] =
    ConfigProvider
      .fromEnv()
      .load(config)
      .foldZIO(
        error => ZIO.foreachDiscard(SettingReader.problems(error))(report) *> stop,
        appConfig =>
          (beforeStart(appConfig).mapError(StartupFailure("Before the start", _)) *>
            ResourceServer.run(serverConfig(appConfig), api(appConfig, _)))
            .catchAll(startupFailure =>
              (ZIO.logErrorCause("The server did not start", Cause.fail(startupFailure.reason)) @@
                LogContext.details("part" -> startupFailure.part)) *> stop
            )
      )

  private def report(name: String, problem: String): UIO[Unit] =
    ZIO.logError("Setting refused") @@ LogContext.details("setting" -> name, "problem" -> problem)

  private def stop: UIO[Unit] = exit(ExitCode.failure)

}
