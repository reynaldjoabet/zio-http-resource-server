package resourceserver.testkit

import java.net.{ServerSocket, URI}
import java.net.http.{HttpClient, HttpRequest, HttpResponse}

import zio.{Task, UIO, ZIO}

import resourceserver.model.Port

/**
  * Sends requests with the client of the JDK, which can send a header twice and leaves the path as
  * it is.
  */
object TestHttpClient {

  final case class Reply(status: Int, body: String, headers: Map[String, String])

  private val client = HttpClient.newBuilder.version(HttpClient.Version.HTTP_1_1).build

  /**
    * The names in [[Reply.headers]] are in lower case.
    */
  def send(
      port: Port,
      path: String,
      headers: List[(String, String)] = Nil,
      method: String = "GET",
      body: String = ""
  ): Task[Reply] = ZIO
    .fromCompletableFuture {
      val request = HttpRequest
        .newBuilder(URI(s"http://localhost:$port$path"))
        .timeout(java.time.Duration.ofSeconds(20))
        .method(method, HttpRequest.BodyPublishers.ofString(body))
      headers.foreach((name, value) => request.header(name, value))
      client.sendAsync(request.build, HttpResponse.BodyHandlers.ofString())
    }
    .map { response =>
      val found = scala.collection.mutable.Map.empty[String, String]
      response.headers.map.forEach((name, values) =>
        found.update(name.toLowerCase(java.util.Locale.ROOT), String.join(", ", values))
      )
      Reply(response.statusCode, response.body, found.toMap)
    }

  /**
    * A port that nothing listens on now.
    */
  val freePort: UIO[Port] = ZIO.succeedBlocking {
    val socket = ServerSocket(0)
    try Port.assume(socket.getLocalPort)
    finally socket.close()
  }

}
