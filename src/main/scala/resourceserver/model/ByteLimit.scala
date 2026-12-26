package resourceserver.model

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/**
  * The most bytes to read of something that another side sends.
  */
type ByteLimit = ByteLimit.T
object ByteLimit extends RefinedSubtype[Int, Positive]
