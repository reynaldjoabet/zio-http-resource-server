package resourceserver.model.database

import io.github.iltotore.iron.*

/**
  * The name or the IPv4 address of the database server.
  */
type DatabaseHost = DatabaseHost.T
object DatabaseHost extends RefinedSubtype[String, DatabaseText]
