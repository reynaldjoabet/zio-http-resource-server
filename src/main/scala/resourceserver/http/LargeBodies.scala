package resourceserver.http

import zio.http.Request

import resourceserver.model.ByteLimit

/**
  * Which requests may have a body of more than 64 KB, such as the upload of a file. Such a body is
  * not in memory when the route gets the request, so the route decides when to read it: after the
  * access token was checked.
  *
  * @param limit
  *   for each of them
  * @param isTakenBy
  *   whether the request is for such a route, by its method and path. Its token was not checked yet
  */
final case class LargeBodies(limit: ByteLimit, isTakenBy: Request => Boolean)
