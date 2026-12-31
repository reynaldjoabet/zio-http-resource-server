package resourceserver.model

import java.util.concurrent.TimeUnit

import scala.compiletime
import scala.concurrent.duration.{Duration, FiniteDuration}

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

// iron defines Positive0 for numbers only
given Constraint[FiniteDuration, Positive0] {

  override inline def test(inline value: FiniteDuration): Boolean = value >= Duration.Zero
  override inline def message: String                             = "Should not be negative"

}

/**
  * A length of time that is not negative.
  */
type NonNegativeDuration = NonNegativeDuration.T
object NonNegativeDuration extends RefinedSubtype[FiniteDuration, Positive0] {

  inline def apply(inline length: Long, unit: TimeUnit): NonNegativeDuration =
    inline if (length >= 0L) assume(FiniteDuration(length, unit))
    else
      compiletime.error(
        "Should not be negative; use NonNegativeDuration.either for a value known only at run time"
      )

}
