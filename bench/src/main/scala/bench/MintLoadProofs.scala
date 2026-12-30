package bench

import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.net.URI
import java.nio.file.{Files, Path}
import java.time.Instant
import java.util.UUID

import scala.jdk.CollectionConverters.*

import com.nimbusds.jose.jwk.{Curve, ECKey}
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import resourceserver.testkit.TestCredentials

/**
  * Makes what `bench/loadtest/dpop.lua` sends: access tokens, each of another client with a key of
  * its own, and DPoP proofs that are sent once. They are valid for a minute, so make them just
  * before they are used.
  *
  * Arguments: the folder of [[LoadTestAuthorizationServer]], the address of the server, and how
  * many tokens and proofs. Writes `tokens.txt`, and `proofs.txt`, whose lines are the number of a
  * token and a proof for it.
  */
object MintLoadProofs {

  private final case class Client(key: ECKey, token: String)

  def main(arguments: Array[String]): Unit = {
    val Array(folderName, address, tokenCount, proofCount) = arguments
    val folder                                             = Path.of(folderName)
    val signingKey                                         = ECKey.parse(Files.readString(folder.resolve("signing-key.json")))
    val clients                                            = inParallel(tokenCount.toInt)(_ => client(signingKey))
    val nonce                                              = nonceOf(address, clients.head)
    val proofs                                             = inParallel(proofCount.toInt) { proofIndex =>
      val clientIndex = proofIndex % clients.size
      s"${clientIndex + 1} ${proof(clients(clientIndex), Some(nonce))}"
    }
    write(folder.resolve("tokens.txt"), clients.map(_.token))
    write(folder.resolve("proofs.txt"), proofs)
  }

  private def client(signingKey: ECKey): Client = {
    val key = ECKeyGenerator(Curve.P_256).generate
    val now = Instant.now.getEpochSecond
    Client(
      key,
      TestCredentials.token(
        claims = _ ++ Map(
          "iat"   -> now.toString,
          "exp"   -> (now + 3600).toString,
          "jti"   -> s"\"${UUID.randomUUID}\"",
          "sub"   -> s"\"${UUID.randomUUID}\"",
          "scope" -> "\"profile:read\"",
          "cnf"   -> TestCredentials.boundTo(key)
        ),
        sign = TestCredentials.withES256(signingKey)
      )
    )
  }

  private def proof(client: Client, nonce: Option[String]): String = TestCredentials.proof(
    client.token,
    header = _ + ("jwk" -> client.key.toPublicJWK.toJSONString),
    claims = defaultClaims =>
      (defaultClaims - "nonce") ++ Map(
        "htu" -> "\"https://api.example/v1/me\"",
        "iat" -> Instant.now.getEpochSecond.toString,
        "jti" -> s"\"${UUID.randomUUID}\""
      ) ++ nonce.map(value => "nonce" -> s"\"$value\""),
    sign = TestCredentials.withES256(client.key)
  )

  /**
    * As a client gets it: from the answer to a proof without one.
    */
  private def nonceOf(address: String, client: Client): String = {
    val request = HttpRequest
      .newBuilder(URI(s"$address/me"))
      .header("Authorization", s"DPoP ${client.token}")
      .header("DPoP", proof(client, None))
      .build()
    val response = HttpClient.newHttpClient.send(request, HttpResponse.BodyHandlers.ofString)
    response.headers
      .firstValue("DPoP-Nonce")
      .orElseThrow(() =>
        IllegalStateException(s"No nonce: ${response.statusCode} ${response.body}")
      )
  }

  private def inParallel[A](count: Int)(make: Int => A): Vector[A] =
    Vector
      .range(0, count)
      .asJava
      .parallelStream()
      .map(n => make(n))
      .toList
      .asScala
      .toVector

  private def write(file: Path, lines: Vector[String]): Unit = {
    val _ = Files.write(file, lines.asJava)
  }

}
