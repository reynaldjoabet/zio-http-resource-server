package resourceserver.model.database

import io.github.iltotore.iron.*

/**
  * The database user that the server connects as.
  */
type DatabaseUser = DatabaseUser.T
object DatabaseUser extends RefinedSubtype[String, DatabaseText]
