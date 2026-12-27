package resourceserver.model.jose

import java.io.File
import java.security.Provider

import com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider

/**
  * Amazon's native crypto library, which checks ES256 and PS256 signatures several times faster
  * than Java's own. Only those checks use it: it is not registered for the whole JVM.
  */
object SignatureProvider {

  /**
    * None where the library cannot be used, such as on another platform than the one it was built
    * for. Java's own crypto is used then.
    */
  val native: Option[Provider] =
    if (hasMusl) None
    else Option(AmazonCorrettoCryptoProvider.INSTANCE).filter(_.getLoadingError == null)

  /**
    * Alpine has musl as its C library, and the native library is built for glibc. Loading it there
    * does not fail, but ends the whole JVM (seen with 2.6.0), so it must not even be tried.
    */
  private def hasMusl: Boolean =
    Option(File("/lib").list).exists(_.exists(_.startsWith("ld-musl-")))

}
