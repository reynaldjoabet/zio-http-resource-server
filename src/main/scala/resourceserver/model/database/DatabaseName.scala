package resourceserver.model.database

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/**
  * A name of a host, a database or a user. Only these characters, because it becomes part of a URL.
  */
type DatabaseName = DatabaseName.T
object DatabaseName
    extends RefinedSubtype[String, DescribedAs[
      Match["[A-Za-z0-9_.-]+"],
      "Should be letters, digits, '_', '.' or '-', and not empty"
    ]]
