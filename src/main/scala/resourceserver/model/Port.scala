package resourceserver.model

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/**
  * The number of a network port. 0 lets the system choose a free one, which only helps in tests.
  */
type Port = Port.T
object Port extends RefinedSubtype[Int, Interval.Closed[0, 65535]]
