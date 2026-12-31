package resourceserver

import java.math.BigInteger
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.Base64
import java.util.UUID

import scala.jdk.CollectionConverters.*

import zio.*
import zio.test.*

import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, KeyOperation, KeyUse}
import com.nimbusds.jose.jwk.gen.{ECKeyGenerator, OctetSequenceKeyGenerator, RSAKeyGenerator}
import resourceserver.config.dpop.DpopNonceConfig
import resourceserver.service.dpop.DpopNonceService
import resourceserver.testkit.{TestHttpClient, TestResourceServer}
import resourceserver.testkit.TestCredentials.*
import resourceserver.testkit.TestHttpClient.Reply

/**
  * The whole server under the attackers of the
  * [[https://openid.net/specs/fapi-attacker-model-2_0-final.html FAPI 2.0 Attacker Model]] that can
  * reach a resource server: those who send it what they like (A1), who run an authorization server
  * of their own (A1a), who control the network (A2) and who read requests that it has answered (A5,
  * which was A7 in earlier versions of the model). A client with a valid token that tries to get
  * more than it may is here as well.
  *
  * Each attack is a valid request with one thing wrong, and the test checks the reason in the log
  * of the server. So a test fails when its check is missing, even if another check would refuse the
  * request too.
  *
  * Not here, because [[ResourceServerSpec]] has them: a revoked token, the same proof at two
  * servers at once, requests that are too large, and an authorization server that is down.
  */
object ResourceServerAttackSpec extends ZIOSpecDefault {

  private type Members = Map[String, String]

  private final class Target(
      val server: TestResourceServer,
      nonces: DpopNonceConfig,
      log: ConcurrentLinkedQueue[(String, String, String)]
  ) {

    def nonceMadeAt(offset: Long): UIO[String] =
      Clock.instant.map(now => DpopNonceService.createAt(nonces.key, now.plusSeconds(offset)))

    /**
      * A proof that fits the token, with a nonce of the server.
      */
    def proofFor(
        token: String,
        claims: Members => Members = identity,
        header: Members => Members = identity,
        sign: Sign = withES256(clientKey)
    ): UIO[String] =
      nonceMadeAt(0).flatMap(nonce =>
        server.newProof(token, Some(nonce), claims = claims, header = header, sign = sign)
      )

    /**
      * The answer, and the lines that the server logged for this request.
      */
    def send(
        headers: List[(String, String)],
        path: String = "/me",
        method: String = "GET",
        body: String = ""
    ): Task[Result] = {
      val id = UUID.randomUUID.toString
      TestHttpClient
        .send(server.port, path, ("X-Request-Id" -> id) :: headers, method, body)
        .map(reply =>
          Result(
            reply,
            log.asScala.toList.collect { case (`id`, problem, line) => (problem, line) }
          )
        )
    }

    def send(token: String, proof: String): Task[Result] =
      send(List("Authorization" -> s"DPoP $token", "DPoP" -> proof))

    def sendToken(
        claims: Members => Members = identity,
        header: Members => Members = identity,
        sign: Sign = withES256(serverKey)
    ): Task[Result] =
      for {
        token  <- server.newToken(claims, header, sign)
        proof  <- proofFor(token)
        result <- send(token, proof)
      } yield result

    def sendProof(
        claims: Members => Members = identity,
        header: Members => Members = identity,
        sign: Sign = withES256(clientKey)
    ): Task[Result] =
      for {
        token  <- server.newToken()
        proof  <- proofFor(token, claims, header, sign)
        result <- send(token, proof)
      } yield result

  }

  private final case class Result(reply: Reply, logged: List[(String, String)]) {

    def problems: List[String] = logged.map((problem, _) => problem).filter(_.nonEmpty)
    def challenge: String      = reply.headers.getOrElse("www-authenticate", "")
    def lines: String          = logged.map((_, line) => line).mkString("\n")

  }

  private val target: ZLayer[Any, Throwable, Target] = {
    val log    = ConcurrentLinkedQueue[(String, String, String)]()
    val logger = new ZLogger[String, Any] {
      def apply(
          trace: Trace,
          fiberId: FiberId,
          logLevel: LogLevel,
          message: () => String,
          cause: Cause[Any],
          context: FiberRefs,
          spans: List[LogSpan],
          annotations: Map[String, String]
      ): Any = annotations
        .get("requestId")
        .foreach(id =>
          log.add(
            (
              id,
              annotations.getOrElse("problem", ""),
              s"${message()} ${annotations.mkString(" ")} ${cause.prettyPrint}"
            )
          )
        )
    }
    val nonces = DpopNonceConfig(nonceKey())
    Runtime.addLogger(logger) >>>
      ZLayer.scoped(TestResourceServer.start(nonces).map(new Target(_, nonces, log)))
  }

  private def refused(result: Result, status: Int, error: String, problem: String) = {
    // InvalidClaims also says which claim
    val problems = result.problems.map(_.takeWhile(_ != '('))
    assertTrue(
      problems == List(problem),
      result.reply.status == status,
      result.challenge.contains(s"error=\"$error\""),
      result.reply.body.contains(s"\"error\":\"$error\""),
      result.reply.headers.get("cache-control").contains("no-store"),
      // The client is not told which check failed, and the log has no token and no proof
      !result.reply.body.contains(problem),
      !result.challenge.contains(problem),
      !result.lines.contains("eyJ")
    )
  }

  private def refuses(name: String, status: Int, error: String, problem: String)(
      attack: Target => Task[Result]
  ) = test(s"refuses $name")(
    ZIO.serviceWithZIO[Target](attack).map(refused(_, status, error, problem))
  )

  private def refusesToken(name: String, problem: String)(attack: Target => Task[Result]) =
    refuses(name, 401, "invalid_token", problem)(attack)

  private def refusesProof(name: String, problem: String)(attack: Target => Task[Result]) =
    refuses(name, 401, "invalid_dpop_proof", problem)(attack)

  private def accepts(name: String)(attack: Target => Task[Result]) =
    test(s"accepts $name")(
      ZIO
        .serviceWithZIO[Target](attack)
        .map(result =>
          assertTrue(
            result.reply.status == 200,
            result.reply.body == """{"subject":"user-1","client":"client-1","scope":"profile:read"}"""
          )
        )
    )

  private def jsonString(value: String): String = s"\"$value\""

  private def publicJwk(key: JWK): String = key.toPublicJWK.toJSONString

  private def numericDateAt(offset: Long): UIO[String] =
    Clock.instant.map(now => (now.getEpochSecond + offset).toString)

  // [[otherKey]] and this one have the ids of the keys of the authorization server
  private val attackerRSAKey = RSAKeyGenerator(2048).keyID("rsa").generate
  private val weakRSAKey     = RSAKeyGenerator(1024, true).generate
  private val p384Key        = ECKeyGenerator(Curve.P_384).generate
  private val sharedKey      = OctetSequenceKeyGenerator(256).generate

  private val curveOrder =
    BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

  private def withSignature(jwt: String)(change: Array[Byte] => Array[Byte]): String = {
    val dot = jwt.lastIndexOf('.')
    s"${jwt.take(dot)}.${base64(change(Base64.getUrlDecoder.decode(jwt.drop(dot + 1))))}"
  }

  /**
    * An ES256 signature is a pair (r, s), and (r, n - s) is a valid one for the same text. Anybody
    * can make it, without the key.
    */
  private def otherValidSignature(jwt: String): String = withSignature(jwt) { signature =>
    val s     = curveOrder.subtract(BigInteger(1, signature.drop(32))).toByteArray.takeRight(32)
    val zeros = new Array[Byte](32 - s.length)
    signature.take(32) ++ zeros ++ s
  }

  /**
    * The last character of a signature of 64 bytes has 4 bits that count for nothing.
    */
  private def sameSignatureWrittenDifferently(jwt: String): String = {
    val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    jwt.init + alphabet.charAt(alphabet.indexOf(jwt.last.toInt) + 1)
  }

  private val baseline = suite("the request that every attack changes")(
    accepts("it unchanged")(_.sendToken()),
    accepts("the scheme in lower case")(target =>
      for {
        token  <- target.server.newToken()
        proof  <- target.proofFor(token)
        result <- target.send(List("Authorization" -> s"dpop $token", "DPoP" -> proof))
      } yield result
    ),
    accepts("several audiences, when we are one")(
      _.sendToken(_.updated("aud", """["https://other.example","https://api.example"]"""))
    ),
    accepts("the same address in capitals")(
      _.sendProof(_.updated("htu", jsonString("HTTPS://API.EXAMPLE/v1/me")))
    ),
    accepts("the same address with the default port")(
      _.sendProof(_.updated("htu", jsonString("https://api.example:443/v1/me")))
    )
  )

  private val forgedTokens = suite("A1a: tokens of another authorization server")(
    refusesToken("the algorithm none, without a signature", "Malformed")(
      _.sendToken(header = _.updated("alg", jsonString("none")), sign = _ => Array.emptyByteArray)
    ),
    refusesToken("the algorithm none, with a signature", "Malformed")(
      _.sendToken(header = _.updated("alg", jsonString("none")))
    ),
    refusesToken("the algorithm None, in another case", "AlgorithmNotAllowed")(
      _.sendToken(header = _.updated("alg", jsonString("None")))
    ),
    refusesToken("HS256 with our public key as the secret", "AlgorithmNotAllowed")(
      _.sendToken(
        header = _.updated("alg", jsonString("HS256")),
        sign = withHS256(publicJwk(serverKey).getBytes)
      )
    ),
    refusesToken("RS256, with the right key", "AlgorithmNotAllowed")(
      _.sendToken(
        header = _ ++ Map("alg" -> jsonString("RS256"), "kid" -> jsonString("rsa")),
        sign = withRS256(serverRSAKey)
      )
    ),
    refusesToken("another EC key with the same kid", "BadSignature")(
      _.sendToken(sign = withES256(otherKey))
    ),
    refusesToken("another RSA key with the same kid", "BadSignature")(
      _.sendToken(
        header = _ ++ Map("alg" -> jsonString("PS256"), "kid" -> jsonString("rsa")),
        sign = withPS256(attackerRSAKey)
      )
    ),
    refusesToken("another key without a kid", "BadSignature")(
      _.sendToken(header = _ - "kid", sign = withES256(otherKey))
    ),
    refusesToken("the key of the client", "BadSignature")(_.sendToken(sign = withES256(clientKey))),
    refusesToken("a kid that does not exist", "UnknownKey")(
      _.sendToken(header = _.updated("kid", jsonString("../../jwks' OR '1'='1")))
    ),
    refusesToken("the kid of a key of another kind", "UnknownKey")(
      _.sendToken(header = _.updated("kid", jsonString("rsa")))
    ),
    refusesToken("Ed25519 with the kid of an EC key", "UnknownKey")(
      _.sendToken(header = _.updated("alg", jsonString("EdDSA")), sign = ed25519("server").sign)
    ),
    refusesToken("its own key in jwk", "BadSignature")(
      _.sendToken(header = _.updated("jwk", publicJwk(otherKey)), sign = withES256(otherKey))
    ),
    refusesToken("the address of its own keys in jku", "BadSignature")(
      _.sendToken(
        header = _.updated("jku", jsonString("https://evil.example/jwks")),
        sign = withES256(otherKey)
      )
    ),
    refusesToken("the address of its own certificate in x5u", "BadSignature")(
      _.sendToken(
        header = _.updated("x5u", jsonString("https://evil.example/cert")),
        sign = withES256(otherKey)
      )
    ),
    refusesToken("an extension in crit", "Malformed")(
      _.sendToken(header = _ ++ Map("crit" -> """["x"]""", "x" -> "1"))
    ),
    refusesToken("another issuer", "WrongIssuer")(
      _.sendToken(_.updated("iss", jsonString("https://evil.example")))
    ),
    refusesToken("an issuer that starts like ours", "WrongIssuer")(
      _.sendToken(_.updated("iss", jsonString("https://as.example.evil.example")))
    ),
    refusesToken("a signature of zeros", "BadSignature")(target =>
      for {
        token       <- target.server.newToken().map(withSignature(_)(_.map(_ => 0.toByte)))
        proof       <- target.proofFor(token)
        foundResult <- target.send(token, proof)
      } yield foundResult
    ),
    refusesToken("the claims of one token with the signature of another", "BadSignature")(target =>
      for {
        mine        <- target.server.newToken().map(_.split('.'))
        others      <- target.server.newToken(_.updated("sub", jsonString("admin"))).map(_.split('.'))
        token        = s"${mine(0)}.${others(1)}.${mine(2)}"
        proof       <- target.proofFor(token)
        foundResult <- target.send(token, proof)
      } yield foundResult
    )
  )

  private val misusedTokens = suite("A1: tokens that are real, but not for this")(
    refusesToken("an ID token", "WrongType")(
      _.sendToken(header = _.updated("typ", jsonString("JWT")))
    ),
    refusesToken("a token without a type", "WrongType")(_.sendToken(header = _ - "typ")),
    refusesToken("a proof as a token", "WrongType")(
      _.sendToken(header = _.updated("typ", jsonString("dpop+jwt")))
    ),
    refusesToken("a token for another API", "WrongAudience")(
      _.sendToken(_.updated("aud", jsonString("https://other.example")))
    ),
    refusesToken("a token for several others", "WrongAudience")(
      _.sendToken(_.updated("aud", """["https://other.example","https://api.example.evil"]"""))
    ),
    refusesToken("an expired token", "Expired")(target =>
      numericDateAt(-12).flatMap(time => target.sendToken(_.updated("exp", time)))
    ),
    refusesToken("a token before its nbf", "NotYetValid")(target =>
      numericDateAt(60).flatMap(time => target.sendToken(_.updated("nbf", time)))
    ),
    refusesToken("a token from the future", "NotYetValid")(target =>
      numericDateAt(60).flatMap(time => target.sendToken(_.updated("iat", time)))
    ),
    refusesToken("a token with auth_time in the future", "NotYetValid")(target =>
      numericDateAt(60).flatMap(time => target.sendToken(_.updated("auth_time", time)))
    ),
    suite("without a claim that has to be there")(
      List("iss", "exp", "aud", "sub", "client_id", "iat", "jti").map(name =>
        refusesToken(name, "InvalidClaims")(_.sendToken(_ - name))
      )*
    ),
    suite("not bound to a DPoP key")(
      refusesToken("a token without cnf", "UnsupportedSenderConstraint")(_.sendToken(_ - "cnf")),
      refusesToken("an empty cnf", "UnsupportedSenderConstraint")(
        _.sendToken(_.updated("cnf", "{}"))
      ),
      refusesToken("a certificate", "UnsupportedSenderConstraint")(
        _.sendToken(_.updated("cnf", s"""{"x5t#S256":"${"A" * 43}"}"""))
      ),
      refusesToken("a certificate and a DPoP key", "UnsupportedSenderConstraint")(
        _.sendToken(
          _.updated("cnf", s"""{"jkt":"${thumbprint(clientKey)}","x5t#S256":"${"A" * 43}"}""")
        )
      )
    ),
    suite("with less scope than the route needs")(
      List(
        "none"          -> ((claims: Members) => claims - "scope"),
        "a longer name" -> ((claims: Members) =>
          claims.updated("scope", jsonString("profile:readonly"))
        ),
        "a shorter name"     -> ((claims: Members) => claims.updated("scope", jsonString("profile"))),
        "capitals"           -> ((claims: Members) => claims.updated("scope", jsonString("PROFILE:READ"))),
        "the name in pieces" -> ((claimMembers: Members) =>
          claimMembers.updated("scope", jsonString("profile: read"))
        )
      ).map((name, change) =>
        refuses(name, 403, "insufficient_scope", "InsufficientScope")(_.sendToken(change))
      )*
    )
  )

  private val leakedRequests = suite("A2, A5: a request that somebody read")(
    test("refuses a proof the second time, also with its signature changed to another valid one") {
      for {
        target         <- ZIO.service[Target]
        token          <- target.server.newToken()
        proof          <- target.proofFor(token)
        firstResult    <- target.send(token, proof)
        repeatedResult <- target.send(token, proof)
        otherResult    <- target.send(token, otherValidSignature(proof))
        rewritten       = sameSignatureWrittenDifferently(proof)
        written        <- target.send(token, rewritten)
      } yield assertTrue(
        firstResult.reply.status == 200,
        otherValidSignature(proof) != proof,
        written.reply.status == 401
      ) && refused(repeatedResult, 401, "invalid_dpop_proof", "Replayed") &&
        refused(otherResult, 401, "invalid_dpop_proof", "Replayed")
    },
    test("the changed signature is a valid one, or the test above says nothing") {
      for {
        target <- ZIO.service[Target]
        token  <- target.server.newToken()
        proof  <- target.proofFor(token)
        result <- target.send(token, otherValidSignature(proof))
      } yield assertTrue(result.reply.status == 200)
    },
    refusesToken("the token with a proof of another key", "KeyBindingMismatch")(
      _.sendProof(header = _.updated("jwk", publicJwk(otherKey)), sign = withES256(otherKey))
    ),
    refusesProof("a proof that names the right key, but is signed with another", "BadSignature")(
      _.sendProof(sign = withES256(otherKey))
    ),
    refusesProof("a proof for another token of the same client", "InvalidOrMissingAccessTokenHash")(
      target =>
        for {
          token  <- target.server.newToken()
          other  <- target.server.newToken()
          proof  <- target.proofFor(other)
          result <- target.send(token, proof)
        } yield result
    ),
    refusesToken("the token as Bearer, with its proof", "BearerSchemeNotAllowed")(target =>
      for {
        token  <- target.server.newToken()
        proof  <- target.proofFor(token)
        result <- target.send(List("Authorization" -> s"Bearer $token", "DPoP" -> proof))
      } yield result
    ),
    refusesProof("the token alone", "Missing")(target =>
      target.server
        .newToken()
        .flatMap(token => target.send(List("Authorization" -> s"DPoP $token")))
    ),
    refusesProof("a proof that is older than a minute", "Expired")(target =>
      numericDateAt(-62).flatMap(time => target.sendProof(_.updated("iat", time)))
    ),
    refusesProof("a proof made for later", "NotYetValid")(target =>
      numericDateAt(60).flatMap(time => target.sendProof(_.updated("iat", time)))
    ),
    suite("a proof for another request")(
      (List("POST", "get", "HEAD").map(method =>
        refusesProof(s"the method $method", "WrongMethod")(
          _.sendProof(_.updated("htm", jsonString(method)))
        )
      ) ++ List(
        "http://api.example/v1/me",
        "https://api.example:8443/v1/me",
        "https://evil.example/v1/me",
        "https://api.example.evil.example/v1/me",
        "https://api.example@evil.example/v1/me",
        "https://user@api.example/v1/me",
        "https://api.example/v1/me/",
        "https://api.example/v1/ME",
        "https://api.example/v1/other",
        "https://api.example/v1%2Fme",
        "https://api.example/me"
      ).map(uri =>
        refusesProof(s"the address $uri", "WrongUri")(
          _.sendProof(_.updated("htu", jsonString(uri)))
        )
      ))*
    ),
    refusesProof("a proof for another host, that headers of a proxy name", "WrongUri")(target =>
      for {
        token  <- target.server.newToken()
        proof  <- target.proofFor(token, _.updated("htu", jsonString("https://evil.example/v1/me")))
        result <- target.send(
                    List(
                      "Authorization"     -> s"DPoP $token",
                      "DPoP"              -> proof,
                      "X-Forwarded-Host"  -> "evil.example",
                      "X-Forwarded-Proto" -> "https",
                      "Forwarded"         -> "host=evil.example;proto=https",
                      "X-Original-URL"    -> "/v1/other",
                      "X-Rewrite-URL"     -> "/v1/other"
                    )
                  )
      } yield result
    ),
    test("A2/A5: proof cannot be replayed via percent-encoded or non-canonical request paths") {
      for {
        target  <- ZIO.service[Target]
        token   <- target.server.newToken()
        proof   <- target.proofFor(token)
        headers  = List("Authorization" -> s"DPoP $token", "DPoP" -> proof)
        first   <- target.send(headers, path = "/me")
        encoded <- target.send(headers, path = "/%6de")
        dotted  <- target.send(headers, path = "/./me")
        doubled <- target.send(headers, path = "//me")
      } yield assertTrue(first.reply.status == 200) &&
        refused(encoded, 401, "invalid_dpop_proof", "Replayed") &&
        refused(dotted, 401, "invalid_dpop_proof", "Replayed") &&
        refused(doubled, 401, "invalid_dpop_proof", "Replayed")
    },
    test("A5: cached DPoP header still enforces key binding, signature, and payload integrity") {
      for {
        target <- ZIO.service[Target]
        token1 <- target.server.newToken()
        proof1 <- target.proofFor(token1)
        warmed <- target.send(token1, proof1)
        // Token bound to a different key, paired with the cached clientKey header
        tokenOther <- target.server.newToken(_.updated("cnf", boundTo(otherKey)))
        proofOther <- target.proofFor(tokenOther)
        wrongKey   <- target.send(tokenOther, proofOther)
        // Cached header with tampered signature
        proofBadSig <- target.proofFor(token1, sign = withES256(otherKey))
        badSig      <- target.send(token1, proofBadSig)
        // Cached header with invalid base64url payload length (4k + 1)
        parts       = proof1.split('.')
        badPayload <- target.send(token1, s"${parts(0)}.a.${parts(2)}")
        // Legitimate follow-up request still works
        after <- target.sendToken()
      } yield assertTrue(warmed.reply.status == 200, after.reply.status == 200) &&
        refused(wrongKey, 401, "invalid_token", "KeyBindingMismatch") &&
        refused(badSig, 401, "invalid_dpop_proof", "BadSignature") &&
        refused(badPayload, 401, "invalid_dpop_proof", "BadSignature")
    },
    test("a proof for GET is not good for HEAD, nor for the path with a slash at the end") {
      for {
        target <- ZIO.service[Target]
        token  <- target.server.newToken()
        headers = target
                    .proofFor(token)
                    .map(proof => List("Authorization" -> s"DPoP $token", "DPoP" -> proof))
        head          <- headers.flatMap(target.send(_, method = "HEAD"))
        slash         <- headers.flatMap(target.send(_, path = "/me/"))
        changedResult <- headers.flatMap(sent =>
                           target.send(("X-HTTP-Method-Override" -> "GET") :: sent, method = "POST")
                         )
      } yield assertTrue(
        head.reply.status >= 400,
        slash.reply.status >= 400,
        changedResult.reply.status >= 400
      )
    }
  )

  private val nonces = suite("A2, A5: proofs made earlier, for their nonce")(
    (List(
      "no nonce"                   -> ((_: Target) => ZIO.succeed("")),
      "a text that is not a nonce" -> ((_: Target) => ZIO.succeed("A" * 48)),
      "a nonce of another server"  -> ((_: Target) =>
        Clock.instant.map(now => DpopNonceService.createAt(nonceKey(), now): String)
      ),
      "a nonce that is too old"       -> ((target: Target) => target.nonceMadeAt(-302)),
      "a nonce from the future"       -> ((target: Target) => target.nonceMadeAt(60)),
      "a nonce with one letter other" -> ((target: Target) =>
        target
          .nonceMadeAt(0)
          .map(nonce => nonce.updated(20, if (nonce.charAt(20) == 'A') 'B' else 'A'))
      )
    ): List[(String, Target => UIO[String])]).map((name, make) =>
      test(s"refuses $name, and gives one that works") {
        for {
          target <- ZIO.service[Target]
          nonce  <- make(target)
          change  = (value: String) =>
                     (claimMembers: Members) =>
                       if (value.isEmpty) claimMembers - "nonce"
                       else claimMembers.updated("nonce", jsonString(value))
          token      <- target.server.newToken()
          result     <- target.proofFor(token, change(nonce)).flatMap(target.send(token, _))
          fresh       = result.reply.headers.getOrElse("dpop-nonce", "")
          nextResult <- target.proofFor(token, change(fresh)).flatMap(target.send(token, _))
        } yield assertTrue(
          result.reply.status == 401,
          result.challenge.contains("error=\"use_dpop_nonce\""),
          fresh.nonEmpty,
          nextResult.reply.status == 200
        )
      }
    )*
  )

  private val forgedProofs = suite("A1: proofs that are not made as they should be")(
    refusesProof("a proof without ath", "InvalidOrMissingAccessTokenHash")(_.sendProof(_ - "ath")),
    refusesProof("a proof without a key", "InvalidOrMissingJwk")(_.sendProof(header = _ - "jwk")),
    refusesProof("a proof with the private key", "Malformed")(
      _.sendProof(header = _.updated("jwk", clientKey.toJSONString))
    ),
    refusesProof("a shared secret as the key", "Malformed")(
      _.sendProof(
        header = _ ++ Map("alg" -> jsonString("HS256"), "jwk" -> sharedKey.toJSONString),
        sign = withHS256(sharedKey.toByteArray)
      )
    ),
    refusesProof("HS256 with the public key as the secret", "AlgorithmNotAllowed")(
      _.sendProof(
        header = _.updated("alg", jsonString("HS256")),
        sign = withHS256(publicJwk(clientKey).getBytes)
      )
    ),
    refusesProof("RS256", "AlgorithmNotAllowed")(
      _.sendProof(
        header = _ ++ Map("alg" -> jsonString("RS256"), "jwk" -> publicJwk(attackerRSAKey)),
        sign = withRS256(attackerRSAKey)
      )
    ),
    refusesProof("an RSA key of 1024 bits", "BadSignature")(
      _.sendProof(
        header = _ ++ Map("alg" -> jsonString("PS256"), "jwk" -> publicJwk(weakRSAKey)),
        sign = withPS256(weakRSAKey)
      )
    ),
    refusesProof("a key on another curve", "BadSignature")(
      _.sendProof(header = _.updated("jwk", publicJwk(p384Key)))
    ),
    refusesProof("a key whose key_ops forbids verify", "BadSignature") { target =>
      val encryptOpsKey =
        ECKey
          .Builder(clientKey)
          .keyOperations(java.util.Set.of(KeyOperation.ENCRYPT))
          .build
      target.sendProof(header = _.updated("jwk", publicJwk(encryptOpsKey)))
    },
    refusesProof("a key whose use is enc", "BadSignature") { target =>
      val encUseKey = ECKey.Builder(clientKey).keyUse(KeyUse.ENCRYPTION).build
      target.sendProof(header = _.updated("jwk", publicJwk(encUseKey)))
    },
    refusesProof("the algorithm none", "Malformed")(
      _.sendProof(header = _.updated("alg", jsonString("none")), sign = _ => Array.emptyByteArray)
    ),
    refusesProof("a signature of zeros", "BadSignature")(
      _.sendProof(sign = _ => new Array[Byte](64))
    ),
    refusesProof("an access token as a proof", "WrongType")(
      _.sendProof(header = _.updated("typ", jsonString("at+jwt")))
    ),
    refusesProof("a proof without a type", "WrongType")(_.sendProof(header = _ - "typ")),
    refusesProof("an extension in crit", "Malformed")(
      _.sendProof(header = _ ++ Map("crit" -> """["x"]""", "x" -> "1"))
    ),
    refusesProof("two proofs", "MultipleProofs")(target =>
      for {
        token  <- target.server.newToken()
        first  <- target.proofFor(token)
        second <- target.proofFor(token)
        result <- target.send(
                    List("Authorization" -> s"DPoP $token", "DPoP" -> first, "DPoP" -> second)
                  )
      } yield result
    ),
    refusesProof("two proofs in one header", "Malformed")(target =>
      for {
        token  <- target.server.newToken()
        first  <- target.proofFor(token)
        second <- target.proofFor(token)
        result <- target.send(token, s"$first, $second")
      } yield result
    ),
    suite("without a claim that has to be there")(
      List("jti", "htm", "htu", "iat").map(name =>
        refusesProof(name, "InvalidClaims")(_.sendProof(_ - name))
      )*
    )
  )

  private val credentials = suite("A1: credentials in the wrong place or form")(
    refuses("two Authorization headers", 400, "invalid_request", "InvalidRequest")(target =>
      for {
        token  <- target.server.newToken()
        proof  <- target.proofFor(token)
        result <- target.send(
                    List(
                      "Authorization" -> s"DPoP $token",
                      "Authorization" -> s"Bearer $token",
                      "DPoP"          -> proof
                    )
                  )
      } yield result
    ),
    refuses("two tokens in one header", 400, "invalid_request", "InvalidRequest")(target =>
      for {
        token  <- target.server.newToken()
        proof  <- target.proofFor(token)
        result <- target.send(s"$token, DPoP $token", proof)
      } yield result
    ),
    refuses("the scheme alone", 400, "invalid_request", "InvalidRequest")(
      _.send(List("Authorization" -> "DPoP"))
    ),
    test("refuses a token in the address, the body, a cookie or under another scheme") {
      for {
        target       <- ZIO.service[Target]
        token        <- target.server.newToken()
        proof         = target.proofFor(token).map("DPoP" -> _)
        foundResults <-
          ZIO.collectAll(
            List(
              proof.flatMap(sent => target.send(List(sent), path = s"/me?access_token=$token")),
              proof.flatMap(sent => target.send(List(sent, "Cookie" -> s"access_token=$token"))),
              proof.flatMap(sent =>
                target.send(
                  List(sent, "Content-Type" -> "application/x-www-form-urlencoded"),
                  body = s"access_token=$token"
                )
              ),
              proof.flatMap(sent => target.send(List(sent, "Authorization" -> s"Basic $token")))
            )
          )
      } yield assertTrue(
        foundResults.map(_.reply.status) == List(401, 401, 401, 401),
        foundResults.map(_.problems) == List.fill(4)(List("MissingOrUnsupportedCredentials")),
        foundResults.forall(!_.challenge.contains("error="))
      )
    }
  )

  /**
    * A client can sign what it likes. Whatever that is, the answer is a refusal and not a failure
    * of the server, which would also show an attacker where to look.
    */
  private val crashes = suite("A1: input that is meant to break the server")(
    test("strange values in a signed proof") {
      val values = List(
        "null",
        "-1",
        "1e999",
        "-1e999",
        "1e-999",
        "9" * 1000,
        "NaN",
        "true",
        "[]",
        "{}",
        "\"\"",
        "\"\\u0000\"",
        "\"\\ud800\"",
        "\"" + "a" * 1500 + "\"",
        "[" * 1200 + "]" * 1200,
        "{\"a\":" * 300 + "1" + "}" * 300,
        "\"unclosed"
      )
      val changes = for {
        name  <- List("jti", "iat", "htm", "htu", "ath", "nonce", "extra")
        value <- values
      } yield (name, value)
      for {
        target <- ZIO.service[Target]
        found  <- ZIO.foreach(changes)((name, value) =>
                   target
                     .sendProof(_.updated(name, value))
                     .map(result => (name, value.take(20), result.reply.status))
                 )
        // A claim that we do not know changes nothing, and a jti is only a name
        wrong = found.filter((name, _, status) =>
                  status != 401 && !(status == 200 && (name == "extra" || name == "jti"))
                )
        afterResult <- target.sendToken()
      } yield assertTrue(wrong.isEmpty, afterResult.reply.status == 200)
    },
    test("strange headers of a token and a proof") {
      val headers = List[Members => Members](
        _.updated("alg", "null"),
        _.updated("alg", "1"),
        _.updated("alg", "[" * 1200 + "]" * 1200),
        _.updated("jwk", "null"),
        _.updated("jwk", "{}"),
        _.updated("jwk", """{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}"""),
        _.updated("jwk", """{"kty":"RSA","n":"AA","e":"AA"}"""),
        _.updated("jwk", """{"kty":"OKP","crv":"Ed25519","x":""}"""),
        _.updated("typ", "{}"),
        _.updated("b64", "false"),
        _.updated("extra", "[" * 1200 + "]" * 1200)
      )
      for {
        target <- ZIO.service[Target]
        tokens <- ZIO.foreach(headers)(change =>
                    target.sendToken(header = change, sign = withES256(otherKey))
                  )
        proofs <- ZIO.foreach(headers)(change =>
                    target.sendProof(header = change, sign = withES256(otherKey))
                  )
        afterResult <- target.sendToken()
      } yield assertTrue(
        tokens.map(_.reply.status).forall(_ == 401),
        proofs.map(_.reply.status).forall(_ == 401),
        afterResult.reply.status == 200
      )
    },
    test("texts that only look like a token or a proof") {
      val texts =
        List("a", "..", "...", "a.b.c", "a.b.c.d.e", "e30.e30.e30", "=.=.=", "%00", "A" * 10_000)
      for {
        target <- ZIO.service[Target]
        valid  <- target.server.newToken()
        proof  <- target.proofFor(valid)
        tokens <- ZIO.foreach(texts)(target.send(_, proof))
        proofs <- ZIO.foreach(texts)(target.send(valid, _))
        // None of them has used up the proof
        afterResult <- target.send(valid, proof)
      } yield assertTrue(
        tokens.map(_.reply.status).forall(status => status == 400 || status == 401),
        proofs.map(_.reply.status).forall(_ == 401),
        afterResult.reply.status == 200
      )
    },
    test("A1: duplicate JSON keys and deeply nested JWS headers are refused without crashing") {
      def rawHeaderJwt(rawHeaderJson: String, payloadJson: String, sign: Sign): String = {
        val input = s"${base64(rawHeaderJson.getBytes)}.${base64(payloadJson.getBytes)}"
        s"$input.${base64(sign(input.getBytes))}"
      }
      for {
        target      <- ZIO.service[Target]
        nowSec      <- Clock.instant.map(_.getEpochSecond)
        nonce       <- target.nonceMadeAt(0)
        tokenPayload =
          s"""{"iss":"https://as.example","aud":"https://api.example","sub":"user-1","client_id":"client-1","jti":"${UUID.randomUUID}","iat":$nowSec,"exp":${nowSec + 300},"scope":"profile:read","cnf":${boundTo(
              clientKey
            )}}"""
        dupTypToken = rawHeaderJwt(
                        """{"typ":"JWT","typ":"at+jwt","alg":"ES256","kid":"server"}""",
                        tokenPayload,
                        withES256(serverKey)
                      )
        dupAlgToken = rawHeaderJwt(
                        """{"typ":"at+jwt","alg":"none","alg":"ES256","kid":"server"}""",
                        tokenPayload,
                        withES256(serverKey)
                      )
        dupCritToken =
          rawHeaderJwt(
            """{"typ":"at+jwt","alg":"ES256","kid":"server","crit":["x"],"crit":null}""",
            tokenPayload,
            withES256(serverKey)
          )
        deepHeaderToken =
          rawHeaderJwt(
            s"""{"typ":"at+jwt","alg":"ES256","kid":"server","x":${"[" * 4000 + "]" * 4000}}""",
            tokenPayload,
            withES256(serverKey)
          )
        validToken  <- target.server.newToken()
        proofPayload =
          s"""{"jti":"${UUID.randomUUID}","htm":"GET","htu":"https://api.example/v1/me","iat":$nowSec,"ath":"${sha256(
              validToken
            )}","nonce":"$nonce"}"""
        dupProof =
          rawHeaderJwt(
            s"""{"typ":"JWT","typ":"dpop+jwt","alg":"ES256","jwk":${publicJwk(clientKey)}}""",
            proofPayload,
            withES256(clientKey)
          )
        tokenResults <- ZIO.foreach(List(dupTypToken, dupAlgToken, dupCritToken, deepHeaderToken))(
                          t => target.proofFor(t).flatMap(target.send(t, _))
                        )
        proofResult <- target.send(validToken, dupProof)
        // Crafted X-Request-Id with quotes/spaces is replaced, never reflected
        badIdReply <- TestHttpClient.send(
                        target.server.port,
                        "/me",
                        List("X-Request-Id" -> "bad\"id with spaces")
                      )
        afterResult <- target.sendToken()
      } yield assertTrue(
        tokenResults.forall(r => r.reply.status == 401 && r.problems == List("Malformed")),
        proofResult.reply.status == 401 && proofResult.problems == List("Malformed"),
        badIdReply.headers
          .get("x-request-id")
          .exists(id => id.length == 36 && !id.contains(" ") && !id.contains("\"")),
        afterResult.reply.status == 200
      )
    }
  )

  def spec = suite("ResourceServer, attacked")(
    baseline,
    forgedTokens,
    misusedTokens,
    leakedRequests,
    nonces,
    forgedProofs,
    credentials,
    crashes
  ).provideShared(target)
    @@ TestAspect.withLiveClock @@ TestAspect.silentLogging @@ TestAspect.timeout(60.seconds)

}
