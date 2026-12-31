package resourceserver.model.error

/**
  * Why the server does not start.
  *
  * @param component
  *   what could not be started, for the logs
  * @param reason
  *   for the logs
  */
final case class StartupFailure(component: String, reason: Any)
