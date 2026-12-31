package resourceserver.infra

import zio.*
import zio.metrics.MetricState
import zio.test.*

object DependencyCallMetricsSpec extends ZIOSpecDefault {

  def spec = suite("DependencyCallMetrics")(
    test("records one duration for each dependency and outcome with the caller's tags") {
      ZIO.tagged("test", "dependency outcomes") {
        for {
          _ <- ZIO.foreachDiscard(DependencyCallMetrics.Dependency.values.toList) { dependency =>
                 DependencyCallMetrics.timed(dependency)(ZIO.unit) *>
                   DependencyCallMetrics.timed(dependency)(ZIO.fail("failed")).either *>
                   DependencyCallMetrics.timed(dependency)(ZIO.interrupt).fork.flatMap(_.await)
               }
          snapshot <- ZIO.metrics
          counts    = snapshot.metrics.toList.flatMap { metric =>
                     val tags = metric.metricKey.tags.map(tag => tag.key -> tag.value).toMap
                     metric.metricState match {
                       case histogram: MetricState.Histogram
                           if metric.metricKey.name == "dependency_call_duration_seconds" && tags
                             .get("test")
                             .contains("dependency outcomes") =>
                         Some((tags("dependency"), tags("result")) -> histogram.count)
                       case _ => None
                     }
                   }.toMap
          expected = for {
                       dependency <- List("database", "introspection", "signing_keys")
                       outcome    <- List("ok", "failed", "cancelled")
                     } yield (dependency, outcome) -> 1L
        } yield assertTrue(counts == expected.toMap)
      }
    }
  )

}
