package resourceserver.model.tracing

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.CompiledMatch

/**
  * The name of this API in the traces: `service.name` of OpenTelemetry.
  */
type TracedServiceName = TracedServiceName.T
object TracedServiceName
    extends RefinedSubtype[
      String,
      DescribedAs[
        CompiledMatch["[A-Za-z0-9_.-]+"],
        "Should be letters, digits, '_', '.' or '-', and not empty"
      ]
    ]
