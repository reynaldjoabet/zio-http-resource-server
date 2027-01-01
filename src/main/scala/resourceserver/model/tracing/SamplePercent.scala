package resourceserver.model.tracing

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/**
  * How many of 100 requests are traced.
  */
type SamplePercent = SamplePercent.T
object SamplePercent
    extends RefinedType[
      Int,
      DescribedAs[Interval.Closed[1, 100], "Should be between 1 and 100"]
    ] {

  given CanEqual[SamplePercent, SamplePercent] = CanEqual.derived

  extension (samplePercent: SamplePercent) {

    /**
      * From 0 to 1, as OpenTelemetry takes it.
      */
    def ratio: Double = samplePercent.value / 100.0
  }

}
