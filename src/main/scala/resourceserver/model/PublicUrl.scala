package resourceserver.model

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/**
  * The address that clients use, without a slash at the end. It is also the name of this API in its
  * metadata (RFC 9728).
  */
type PublicUrl = PublicUrl.T
object PublicUrl
    extends RefinedSubtype[String, DescribedAs[
      HttpsTextWithoutQuery & Not[EndWith["/"]],
      "Should be an https URL with a host, without a query, a fragment or a slash at the end"
    ]]
