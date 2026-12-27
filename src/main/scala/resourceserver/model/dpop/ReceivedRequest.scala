package resourceserver.model.dpop

/**
  * The request that was received. Its proof has to be made for this method and address.
  *
  * @param uri
  *   the address that clients use, without query and fragment. Behind a proxy, build it from the
  *   public address in the configuration and the path, not from the `Host` header, which the sender
  *   chooses
  */
final case class ReceivedRequest(method: HttpMethod, uri: HttpTargetUri)
