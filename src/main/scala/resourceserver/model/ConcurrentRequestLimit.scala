package resourceserver.model

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

type ConcurrentRequestLimit = ConcurrentRequestLimit.T
object ConcurrentRequestLimit extends RefinedSubtype[Int, Interval.Closed[1, 10000]]
