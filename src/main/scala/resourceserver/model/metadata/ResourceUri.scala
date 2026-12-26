package resourceserver.model.metadata

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.AbsoluteUri

/**
  * A `resource`: an absolute URI without a fragment (RFC 8707 section 2).
  */
type ResourceUri = ResourceUri.T
object ResourceUri extends RefinedSubtype[String, MaxLength[4000] & AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived
}
