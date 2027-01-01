package resourceserver.model.tracing

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.CompiledMatch

/**
  * Where traces are sent, such as `http://otel-collector:4318/v1/traces`. Also http, because a
  * collector is usually next to the server, and a trace holds no token and nothing a client sent.
  */
type TracesUrl = TracesUrl.T
object TracesUrl
    extends RefinedSubtype[
      String,
      DescribedAs[
        CompiledMatch["(?i)https?://[a-z0-9.\\[\\]-][a-z0-9.:\\[\\]-]*+/[a-z0-9._~/-]++"],
        "Should be an http or https URL with a path, such as /v1/traces, and no user, query or fragment"
      ]
    ]
