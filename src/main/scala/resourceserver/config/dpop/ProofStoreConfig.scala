package resourceserver.config.dpop

import resourceserver.config.database.DatabaseConfig

/**
  * Where the used proofs are kept.
  */
enum ProofStoreConfig {

  case Postgres(database: DatabaseConfig)

  /**
    * For one server only, which also forgets them when it restarts. So only for development.
    */
  case Memory

}

object ProofStoreConfig {
  given CanEqual[ProofStoreConfig, ProofStoreConfig] = CanEqual.derived
}
