package resourceserver.model.metadata

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.AbsoluteUri

/**
  * The resource identifier of an API, a `resource`: an absolute URI without a fragment (RFC 8707
  * section 2). In the metadata it must also be https (RFC 9728 section 1.2), which
  * [[resourceserver.model.PublicUrl]] makes sure of.
  */
type ResourceIdentifier = ResourceIdentifier.T
object ResourceIdentifier extends RefinedSubtype[String, MaxLength[4000] & AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived
}
