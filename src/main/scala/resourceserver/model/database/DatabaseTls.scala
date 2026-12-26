package resourceserver.model.database

/**
  * How the connection to the database is protected.
  */
enum DatabaseTls derives CanEqual {

  /**
    * Encrypted, with a certificate that the JVM trusts and that names the host.
    */
  case Verified

  /**
    * Not at all. For a database on the same machine.
    */
  case Disabled

}
