package resourceserver.testkit

/**
  * The signing algorithms that IANA lists, read on 2026-12-23. Those that are only for keys are
  * left out.
  */
object RegisteredValues {

  private def words(text: String): Set[String] = text.split("\\s+").filter(_.nonEmpty).toSet

  val SigningAlgorithms: Set[String] = words("""
    HS256 HS384 HS512 RS256 RS384 RS512 ES256 ES384 ES512 PS256 PS384 PS512 none EdDSA ES256K
    ML-DSA-44 ML-DSA-65 ML-DSA-87 Ed25519 Ed448
  """)

}
