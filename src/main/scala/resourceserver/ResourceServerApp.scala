package resourceserver

import java.io.BufferedOutputStream
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Instant
import java.util.concurrent.{ArrayBlockingQueue, TimeUnit}
import java.util.concurrent.atomic.{AtomicBoolean, AtomicLong}

import scala.annotation.unused
import scala.util.control.NonFatal

import zio.*
import zio.logging.slf4j.bridge.Slf4jBridge
import zio.logging.LogFilter
import zio.metrics.Metric

import resourceserver.config.{LogLevelConfig, ServerConfig, SettingReader, ShutdownConfig}
import resourceserver.http.ApiDefinition
import resourceserver.infra.{LogContext, PostgresDatabase}
import resourceserver.model.error.StartupFailure

/**
  * The main class of an application: reads its settings from the environment, checks all of them,
  * and serves its API until the process is stopped.
  *
  * {{{
  * object Main extends ResourceServerApp[ServerConfig](ServerConfig.config, identity) {
  *   def api(config: ServerConfig, database: Option[PostgresDatabase]) = ZIO.succeed(...)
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
      database: Option[PostgresDatabase]
  ): ZIO[Scope, Throwable, ApiDefinition]

  /**
    * Runs once the settings are accepted, before the server opens its database and looks for its
    * tables. A failure stops the start. Does nothing unless an application overrides it.
    */
  def beforeStart(@unused config: C): Task[Unit] = ZIO.unit

  /**
    * One JSON object for each line, also for the libraries. Formatting and stdout writes run on a
    * dedicated thread. Reserve queue capacity for warnings and errors without blocking callers.
    */
  override val bootstrap: ZLayer[ZIOAppArgs, Any, Any] = {
    val level      = LogLevelConfig.bootstrapLevel(sys.env)
    val filter     = LogFilter.logLevel(level)
    val asyncLayer = ZLayer.scoped {
      ZIO
        .acquireRelease(ZIO.succeed(ResourceServerApp.AsyncJsonLogWriter()))(writer =>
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
          writer.publishMetrics.repeat(Schedule.spaced(1.second)).forkScoped *> ZIO
            .withLoggerScoped(logger)
        }
    }
    Runtime.removeDefaultLoggers >>> (asyncLayer >+> Slf4jBridge.init(filter))
  }

  override def gracefulShutdownTimeout: Duration = ShutdownConfig.gracefulShutdownTimeout(sys.env)

  final def run: ZIO[Any, Any, Any] =
    ConfigProvider
      .fromEnv()
      .load(config)
      .foldZIO(
        error =>
          ZIO.foreachDiscard(SettingReader.describeErrors(error))(
            logSettingError
          ) *> exitWithFailure,
        appConfig =>
          (beforeStart(appConfig).mapError(StartupFailure("Before the start", _)) *>
            ResourceServer.run(serverConfig(appConfig), api(appConfig, _)))
            .catchAll(startupFailure =>
              (ZIO.logErrorCause("The server did not start", Cause.fail(startupFailure.reason)) @@
                LogContext.details("part" -> startupFailure.component)) *> exitWithFailure
            )
      )

  private def logSettingError(name: String, problem: String): UIO[Unit] =
    ZIO.logError("Setting refused") @@ LogContext.details("setting" -> name, "problem" -> problem)

  private def exitWithFailure: UIO[Unit] = exit(ExitCode.failure)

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
  private[resourceserver] final class AsyncJsonLogWriter(
      sink: java.io.OutputStream = java.lang.System.out,
      capacity: Int = 65_536
  ) {

    private val queue                 = ArrayBlockingQueue[LogEntry](capacity)
    private val dropped               = AtomicLong()
    private val saturationCount       = AtomicLong()
    private val failures              = AtomicLong()
    private val hasIncompleteDelivery = AtomicBoolean(false)
    private val priorityReserve       = capacity / 16
    private val running               = AtomicBoolean(true)
    private val out                   = BufferedOutputStream(sink, 64 * 1024)
    private val batch                 = java.util.ArrayList[LogEntry](256)
    private val buffer                = new java.lang.StringBuilder(512)

    private def flush(): Unit = {
      out.flush()
      sink match {
        case stream: java.io.PrintStream if stream.checkError() =>
          throw new java.io.IOException("Log output failed")
        case _ => ()
      }
    }

    private val worker: Thread = {
      val thread = Thread(
        () =>
          try {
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
                if (queue.isEmpty) flush()
              }
            }
            flush()
          } catch {
            case NonFatal(_) =>
              hasIncompleteDelivery.set(true)
              running.set(false)
              val _ = failures.incrementAndGet()
          },
        "json-log-writer"
      )
      thread.setDaemon(true)
      thread.start()
      thread
    }

    private val _ = worker

    def publishMetrics: UIO[Unit] =
      ZIO.suspendSucceed {
        Metric.gauge("log_queue_depth").set(queue.size.toDouble) *>
          Metric.counter("log_queue_saturation_total").incrementBy(saturationCount.getAndSet(0L)) *>
          Metric.counter("log_dropped_total").incrementBy(dropped.getAndSet(0L)) *>
          Metric.counter("log_writer_failures_total").incrementBy(failures.getAndSet(0L))
      }

    def enqueue(entry: LogEntry): Unit = synchronized {
      val isHighPriority =
        entry.level == LogLevel.Warning.label || entry.level == LogLevel.Error.label ||
          entry.level == LogLevel.Fatal.label
      if (!running.get) {
        val _ = dropped.incrementAndGet()
      } else if (
        (!isHighPriority && queue.remainingCapacity <= priorityReserve) || !queue.offer(entry)
      ) {
        hasIncompleteDelivery.set(true)
        val _ = saturationCount.incrementAndGet()
        val _ = dropped.incrementAndGet()
      }
    }

    def close(): Unit = {
      synchronized(running.set(false))
      worker.join(1500L)
      if (worker.isAlive || hasIncompleteDelivery.get)
        java.lang.System.err.println("JSON logger stopped with incomplete delivery")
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
