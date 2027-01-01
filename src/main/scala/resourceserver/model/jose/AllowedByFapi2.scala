package resourceserver.model.jose

import io.github.iltotore.iron.Constraint

/**
  * The rule of [[SignatureAlgorithms]].
  */
final class AllowedByFapi2

object AllowedByFapi2 {

  val Message: String =
    s"Should be one or more of ${JwsAlgorithm.Fapi2Algorithms.mkString(", ")}, separated by commas"

  given Constraint[List[JwsAlgorithm], AllowedByFapi2] {

    override inline def test(inline value: List[JwsAlgorithm]): Boolean =
      areAllowed(value)

    override inline def message: String = Message

  }

  def areAllowed(algorithms: List[JwsAlgorithm]): Boolean =
    algorithms.nonEmpty && algorithms.forall(_.isAllowedByFapi2)

}
