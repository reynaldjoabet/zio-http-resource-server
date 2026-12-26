package resourceserver.model.metadata

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import resourceserver.model.*

/**
  * How a bearer token can be sent to an API: one of the `bearer_methods_supported` (RFC 9728
  * section 2). The FAPI 2.0 Security Profile (section 5.3.4) asks for the header and forbids the
  * URL, so the other methods have no constant.
  */
type BearerMethod = BearerMethod.T
object BearerMethod extends RefinedSubtype[String, UnquotedAscii] {

  given CanEqual[T, T] = CanEqual.derived

  /**
    * In the `Authorization` header (RFC 6750 section 2.1).
    */
  val Header: BearerMethod = BearerMethod("header")

}
