package resourceserver.model.database

/**
  * Whether the connection to the database uses TLS. PostgreSQL's modes in between are left out,
  * because they encrypt without fully checking the server, or fall back to no encryption.
  */
enum DatabaseTls derives CanEqual {

  /**
    * Encrypted, and the certificate of the server must be trusted by the JVM and name the host
    * (`sslmode=verify-full`). A private certificate authority must be added to the trust store of
    * the JVM.
    */
  case Verified

  /**
    * Not encrypted (`sslmode=disable`). Only for a database on the same machine.
    */
  case Disabled

}
