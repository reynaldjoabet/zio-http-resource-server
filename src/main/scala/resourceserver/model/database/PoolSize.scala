package resourceserver.model.database

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

type PoolSize = PoolSize.T
object PoolSize extends RefinedSubtype[Int, Interval.Closed[1, 100]]
