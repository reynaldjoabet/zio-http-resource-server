package resourceserver.model.database

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/**
  * The name of the database on its server.
  */
type DatabaseName = DatabaseName.T
object DatabaseName extends RefinedSubtype[String, DatabaseText]

/**
  * The rule of [[DatabaseHost]], [[DatabaseName]] and [[DatabaseUser]]. Only these characters,
  * because the first two become part of a URL.
  */
type DatabaseText =
  DescribedAs[
    Match["[A-Za-z0-9_.-]+"],
    "Should be letters, digits, '_', '.' or '-', and not empty"
  ]
