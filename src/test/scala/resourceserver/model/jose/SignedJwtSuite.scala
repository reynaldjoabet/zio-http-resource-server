package resourceserver.model.jose

import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jose.jwk.JWK
import munit.FunSuite
import resourceserver.testkit.TestCredentials.*

class SignedJwtSuite extends FunSuite {

  test("the native library is used on this computer") {
    assert(SignatureProvider.native.nonEmpty)
  }

  private def checksSignatures(algorithm: String, sign: Sign, key: JWK, other: JWK): Unit = {
    def signedBy(key: JWK, sign: Sign): Boolean =
      SignedJwt
        .read(token(header = _ + ("alg" -> s"\"$algorithm\""), sign = sign))
        .exists(_.isVerifiedBy(key))

    def changed(change: Array[Byte] => Array[Byte]): Boolean = signedBy(key, sign.andThen(change))

    test(s"$algorithm: accepts the signature of the key")(assert(signedBy(key, sign)))
    test(s"$algorithm: refuses another key")(assert(!signedBy(other, sign)))
    test(s"$algorithm: refuses another text") {
      assert(!signedBy(key, input => sign(input :+ 'x'.toByte)))
    }
    test(s"$algorithm: refuses a signature with one changed bit") {
      assert(!changed(bytes => bytes.updated(bytes.length - 1, (bytes.last ^ 1).toByte)))
    }
    test(s"$algorithm: refuses a signature of zeros")(assert(!changed(_.map(_ => 0.toByte))))
    test(s"$algorithm: refuses a signature of the wrong length") {
      assert(!changed(_.dropRight(1)))
      assert(!changed(_ :+ 0.toByte))
      assert(!changed(_.take(0)))
    }
  }

  checksSignatures("ES256", withES256(serverKey), serverKey, otherKey)
  checksSignatures(
    "PS256",
    withPS256(serverRSAKey),
    serverRSAKey,
    RSAKeyGenerator(2048).generate
  )

}
