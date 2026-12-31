package resourceserver.model

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

type BindHost = BindHost.T
object BindHost
    extends RefinedSubtype[String, DescribedAs[
      Match["[A-Za-z0-9.:_-]+"],
      "Should be the name or the address of a network interface"
    ]]
