package resourceserver.model.error

/**
  * Stable labels shared by logs and metrics.
  */
enum AuthDependency(val label: String) derives CanEqual {

  case Introspection extends AuthDependency("introspection")
  case SigningKeys   extends AuthDependency("signing keys")
  case ProofStore    extends AuthDependency("used proofs")

}
