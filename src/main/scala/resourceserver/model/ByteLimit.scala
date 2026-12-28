package resourceserver.model

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/**
  * The most bytes to read of something that another side sends, or to keep for sending.
  */
type ByteLimit = ByteLimit.T
object ByteLimit extends RefinedSubtype[Int, Positive]
