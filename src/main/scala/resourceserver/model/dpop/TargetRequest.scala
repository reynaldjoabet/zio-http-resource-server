package resourceserver.model.dpop

/**
  * The request that a proof has to be made for.
  *
  * @param uri
  *   the address that clients use, without query and fragment. Behind a proxy, build it from the
  *   public address in the configuration and the path, not from the `Host` header, which the sender
  *   chooses
  */
final case class TargetRequest(method: HttpMethod, uri: HttpTargetUri)
