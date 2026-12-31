package resourceserver.config

import java.util.concurrent.TimeUnit.SECONDS

import zio.*

import resourceserver.model.NonNegativeDuration

/**
  * How long the whole shutdown may take. ZIO waits without a limit, so one step that hangs would
  * keep the process alive until it is killed.
  */
object ShutdownConfig {

  private val DrainSetting = "SHUTDOWN_DRAIN_SECONDS"
  private val MaxDrain     = 300
  private val DefaultDrain = NonNegativeDuration(5, SECONDS)

  val drain: Config[NonNegativeDuration] =
    SettingReader.seconds(DrainSetting, MaxDrain).withDefault(DefaultDrain)

  /**
    * What requests that were started get to finish, after the drain.
    */
  val InFlightRequestTimeout: Duration = 20.seconds

  /**
    * For the database, the HTTP client and what else is closed after the server.
    */
  private val CleanupTime: Duration = 3.seconds

  /**
    * 28 seconds with the default, so less than the 30 that Kubernetes waits. It reads the variable
    * itself, because the process can be stopped before its configuration is read.
    */
  def gracefulShutdownTimeout(environment: Map[String, String]): Duration = {
    val seconds =
      environment.get(DrainSetting).flatMap(_.toIntOption).filter(n => n >= 0 && n <= MaxDrain)
    seconds.fold(Duration.fromScala(DefaultDrain))(_.seconds) + InFlightRequestTimeout + CleanupTime
  }

}
