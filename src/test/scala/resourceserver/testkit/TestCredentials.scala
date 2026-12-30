package resourceserver.testkit

import java.security.{KeyPairGenerator, MessageDigest, SecureRandom, Signature}
import java.time.Instant
import java.util.Base64

import zio.ZIO

import resourceserver.config.token.AccessTokenConfig
import resourceserver.repository.keys.SigningKeyRepository
import com.nimbusds.jose.crypto.{ECDSASigner, MACSigner, RSASSASigner}
import com.nimbusds.jose.crypto.opts.AllowWeakRSAKey
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, OctetKeyPair, RSAKey}
import com.nimbusds.jose.jwk.gen.{ECKeyGenerator, RSAKeyGenerator}
import com.nimbusds.jose.util.Base64URL
import resourceserver.config.dpop.DpopNonceConfig
import resourceserver.model.*
import resourceserver.model.dpop.{
  DpopNonce,
  DpopNonceKey,
  HttpMethod,
  HttpTargetUri,
  ReceivedRequest
}
import resourceserver.model.jose.AudienceMember
import resourceserver.model.token.*
import resourceserver.service.dpop.DpopNonceService

/**
  * A valid token and proof, whose parts a test can change one at a time. The JWTs are put together
  * as text, so that they can be wrong in ways that a library would not allow.
  */
object TestCredentials {

  val now: Instant = Instant.ofEpochSecond(1_800_000_000L)

  val config: AccessTokenConfig =
    AccessTokenConfig(Issuer("https://as.example"), AudienceMember("https://api.example"))

  val request: ReceivedRequest =
    ReceivedRequest(HttpMethod("GET"), HttpTargetUri("https://api.example/accounts"))

  def valueOf[A](result: Either[String, A]): A =
    result.fold(message => throw AssertionError(message), identity)

  def nonceKey(): DpopNonceKey = {
    val bytes = new Array[Byte](32)
    SecureRandom().nextBytes(bytes)
    valueOf(DpopNonceKey.either(Base64.getEncoder.encodeToString(bytes)))
  }

  private val serverNonceKey = nonceKey()

  val nonceService: DpopNonceService = DpopNonceService(DpopNonceConfig(serverNonceKey))

  /**
    * A nonce that [[nonceService]] made at this moment.
    */
  def nonceFrom(time: Instant): DpopNonce = DpopNonceService.createAt(serverNonceKey, time)

  val serverKey: ECKey     = ECKeyGenerator(Curve.P_256).keyID("server").generate
  val serverRSAKey: RSAKey = RSAKeyGenerator(2048).keyID("rsa").generate
  val clientKey: ECKey     = ECKeyGenerator(Curve.P_256).generate
  val otherKey: ECKey      = ECKeyGenerator(Curve.P_256).keyID("server").generate

  type Sign = Array[Byte] => Array[Byte]

  def base64(bytes: Array[Byte]): String = Base64.getUrlEncoder.withoutPadding.encodeToString(bytes)

  def sha256(text: String): String = base64(
    MessageDigest.getInstance("SHA-256").digest(text.getBytes)
  )

  def withES256(key: ECKey): Sign = input => ECDSASigner(key).sign(header("ES256"), input).decode

  /**
    * Also with a key that is too short, which Nimbus does not sign with unless it is told to.
    */
  def withPS256(key: RSAKey): Sign = input =>
    RSASSASigner(key.toPrivateKey, java.util.Set.of(AllowWeakRSAKey.getInstance))
      .sign(header("PS256"), input)
      .decode

  def withRS256(key: RSAKey): Sign = input => RSASSASigner(key).sign(header("RS256"), input).decode

  def withHS256(secret: Array[Byte]): Sign = input =>
    MACSigner(secret).sign(header("HS256"), input).decode

  private def header(algorithm: String) =
    com.nimbusds.jose.JWSHeader(com.nimbusds.jose.JWSAlgorithm.parse(algorithm))

  /**
    * An Ed25519 key from the JDK: how to sign with it, and its public JWK.
    */
  def ed25519(keyId: String): (sign: Sign, key: OctetKeyPair) = {
    val pair       = KeyPairGenerator.getInstance("Ed25519").generateKeyPair
    val sign: Sign = input => {
      val signature = Signature.getInstance("Ed25519")
      signature.initSign(pair.getPrivate)
      signature.update(input)
      signature.sign
    }
    val point = pair.getPublic.getEncoded.takeRight(32)
    (sign, OctetKeyPair.Builder(Curve.Ed25519, Base64URL.encode(point)).keyID(keyId).build)
  }

  /**
    * `members` are name and JSON.
    */
  private def json(members: Map[String, String]): String =
    members.map((name, value) => s"\"$name\":$value").mkString("{", ",", "}")

  def jwt(header: Map[String, String], claims: Map[String, String], sign: Sign): String = {
    val input = s"${base64(json(header).getBytes)}.${base64(json(claims).getBytes)}"
    s"$input.${base64(sign(input.getBytes))}"
  }

  val tokenHeader: Map[String, String] =
    Map("typ" -> "\"at+jwt\"", "alg" -> "\"ES256\"", "kid" -> "\"server\"")

  def thumbprint(key: JWK): String = key.computeThumbprint.toString
  def boundTo(key: JWK): String    = s"""{"jkt":"${thumbprint(key)}"}"""

  val tokenClaims: Map[String, String] = Map(
    "iss"       -> "\"https://as.example\"",
    "aud"       -> "\"https://api.example\"",
    "sub"       -> "\"user-1\"",
    "client_id" -> "\"client-1\"",
    "jti"       -> "\"token-1\"",
    "iat"       -> now.getEpochSecond.toString,
    "exp"       -> (now.getEpochSecond + 300).toString,
    "scope"     -> "\"accounts:read accounts:write\"",
    "cnf"       -> boundTo(clientKey)
  )

  def token(
      header: Map[String, String] => Map[String, String] = identity,
      claims: Map[String, String] => Map[String, String] = identity,
      sign: Sign = withES256(serverKey)
  ): String = jwt(header(tokenHeader), claims(tokenClaims), sign)

  def accessToken(text: String): AccessToken = valueOf(AccessToken.either(text))

  def proof(
      token: String,
      header: Map[String, String] => Map[String, String] = identity,
      claims: Map[String, String] => Map[String, String] = identity,
      sign: Sign = withES256(clientKey)
  ): String =
    jwt(
      header(
        Map(
          "typ" -> "\"dpop+jwt\"",
          "alg" -> "\"ES256\"",
          "jwk" -> clientKey.toPublicJWK.toJSONString
        )
      ),
      claims(
        Map(
          "jti"   -> "\"proof-1\"",
          "htm"   -> "\"GET\"",
          "htu"   -> "\"https://api.example/accounts\"",
          "iat"   -> now.getEpochSecond.toString,
          "ath"   -> s"\"${sha256(token)}\"",
          "nonce" -> s"\"${nonceFrom(now)}\""
        )
      ),
      sign
    )

  /**
    * Keys that never change.
    */
  def fixedKeys(keys: JWK*): SigningKeyRepository = {
    val all = keys.toList.map(_.toPublicJWK)
    keyId => ZIO.succeed(all.filter(key => keyId.forall(id => Option(key.getKeyID).contains(id))))
  }

  val signingKeys: SigningKeyRepository = fixedKeys(serverKey, serverRSAKey)

}
