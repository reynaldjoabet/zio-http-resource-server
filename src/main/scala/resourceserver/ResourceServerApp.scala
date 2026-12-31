package resourceserver

import java.io.BufferedOutputStream
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Instant
import java.util.concurrent.{ArrayBlockingQueue, TimeUnit}
import java.util.concurrent.atomic.AtomicBoolean

import scala.annotation.unused

import zio.*
import zio.logging.slf4j.bridge.Slf4jBridge
import zio.logging.LogFilter

import resourceserver.config.{LogLevelSetting, ServerConfig, SettingReader, ShutdownLimit}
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
    * One JSON object for each line, also for the libraries. Formatting and stdout writes run on a
    * dedicated thread. A full queue backpressures producers until space is available.
    */
  override val bootstrap: ZLayer[ZIOAppArgs, Any, Any] = {
    val level      = LogLevelSetting.from(sys.env)
    val filter     = LogFilter.logLevel(level)
    val asyncLayer = ZLayer.scoped {
      ZIO
        .acquireRelease(ZIO.succeed(ResourceServerApp.AsyncJsonOut()))(writer =>
          ZIO.succeedBlocking(writer.close())
        )
        .flatMap { writer =>
          val logger: ZLogger[String, Unit] = new ZLogger[String, Unit] {
            def apply(
                trace: Trace,
                fiberId: FiberId,
                logLevel: LogLevel,
                message: () => String,
                cause: Cause[Any],
                context: FiberRefs,
                spans: List[LogSpan],
                annotations: Map[String, String]
            ): Unit =
              if (logLevel.ordinal >= level.ordinal) {
                writer.enqueue(
                  ResourceServerApp.LogEntry(
                    timestampMillis = java.lang.System.currentTimeMillis(),
                    level = logLevel.label,
                    thread = fiberId.threadName,
                    message = message(),
                    cause = Option.unless(cause.isEmpty)(cause.prettyPrint),
                    annotations = annotations
                  )
                )
              }
          }
          ZIO.withLoggerScoped(logger)
        }
    }
    Runtime.removeDefaultLoggers >>> (asyncLayer >+> Slf4jBridge.init(filter))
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

private object ResourceServerApp {

  private[resourceserver] final case class LogEntry(
      timestampMillis: Long,
      level: String,
      thread: String,
      message: String,
      cause: Option[String],
      annotations: Map[String, String]
  )

  /**
    * Single-consumer buffered JSON formatter and writer for stdout. Offloads JSON serialization and
    * syscalls off ZIO worker threads while flushing cleanly on shutdown.
    */
  private[resourceserver] final class AsyncJsonOut(
      sink: java.io.OutputStream = java.lang.System.out,
      capacity: Int = 65_536
  ) {

    private val queue   = ArrayBlockingQueue[LogEntry](capacity)
    private val running = AtomicBoolean(true)
    private val out     = BufferedOutputStream(sink, 64 * 1024)
    private val batch   = java.util.ArrayList[LogEntry](256)
    private val buffer  = new java.lang.StringBuilder(512)

    private val worker: Thread = {
      val thread = Thread(
        () => {
          while (running.get || !queue.isEmpty) {
            val first = queue.poll(50, TimeUnit.MILLISECONDS)
            if (first != null) {
              writeEntry(first)
              val _ = queue.drainTo(batch, 256)
              var i = 0
              val n = batch.size
              while (i < n) {
                writeEntry(batch.get(i))
                i += 1
              }
              batch.clear()
              if (queue.isEmpty) out.flush()
            }
          }
          out.flush()
        },
        "json-log-writer"
      )
      thread.setDaemon(true)
      thread.start()
      thread
    }

    private val _ = worker

    private var warned = false

    def enqueue(entry: LogEntry): Unit = synchronized {
      if (!running.get) throw IllegalStateException("JSON logger closed")
      if (!queue.offer(entry)) {
        if (!warned) {
          warned = true
          java.lang.System.err.println("JSON log queue full, waiting for stdout")
        }
        var interrupted = false
        var pending     = true
        while (pending) {
          if (!worker.isAlive) throw IllegalStateException("JSON log writer stopped")
          try pending = !queue.offer(entry, 100, TimeUnit.MILLISECONDS)
          catch { case _: InterruptedException => interrupted = true }
        }
        if (interrupted) Thread.currentThread().interrupt()
      }
    }

    def close(): Unit = {
      synchronized(running.set(false))
      worker.join()
    }

    private def writeEntry(entry: LogEntry): Unit = {
      buffer.setLength(0)
      val _ = buffer.append("{\"timestamp\":\"")
      val _ = buffer.append(Instant.ofEpochMilli(entry.timestampMillis).toString)
      val _ = buffer.append("\",\"level\":\"")
      appendEscaped(entry.level)
      val _ = buffer.append("\",\"thread\":\"")
      appendEscaped(entry.thread)
      val _ = buffer.append("\",\"message\":\"")
      appendEscaped(entry.message)
      val _ = buffer.append('"')
      entry.cause.foreach { c =>
        val _ = buffer.append(",\"cause\":\"")
        appendEscaped(c)
        val _ = buffer.append('"')
      }
      if (entry.annotations.nonEmpty) {
        val iter = entry.annotations.iterator
        while (iter.hasNext) {
          val (k, v) = iter.next()
          val _      = buffer.append(",\"")
          appendEscaped(k)
          val _ = buffer.append("\":\"")
          appendEscaped(v)
          val _ = buffer.append('"')
        }
      }
      val _ = buffer.append("}\n")
      out.write(buffer.toString.getBytes(UTF_8))
    }

    private def appendEscaped(text: String): Unit = {
      var i   = 0
      val len = text.length
      while (i < len) {
        val c = text.charAt(i)
        c match {
          case '"'           => val _ = buffer.append("\\\"")
          case '\\'          => val _ = buffer.append("\\\\")
          case '\n'          => val _ = buffer.append("\\n")
          case '\r'          => val _ = buffer.append("\\r")
          case '\t'          => val _ = buffer.append("\\t")
          case ch if ch < 32 => val _ = buffer.append(f"\\u${ch.toInt}%04x")
          case ch            => val _ = buffer.append(ch)
        }
        i += 1
      }
    }

  }

}
