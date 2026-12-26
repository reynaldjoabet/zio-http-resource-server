package resourceserver.model

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

type RequestLimit = RequestLimit.T
object RequestLimit extends RefinedSubtype[Int, Interval.Closed[1, 10000]]
