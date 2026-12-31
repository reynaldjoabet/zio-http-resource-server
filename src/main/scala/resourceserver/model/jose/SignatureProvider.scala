package resourceserver.model.jose

import java.io.File
import java.security.Provider

import com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider

/**
  * Amazon's native crypto library, which checks ES256 and PS256 signatures several times faster
  * than Java's own. Only those checks and client assertions use it: it is not registered for the
  * whole JVM.
  */
object SignatureProvider {

  private val CorrettoClassName =
    "com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider"

  /**
    * None where the library cannot be used, such as on another platform than the one it was built
    * for, or when the optional native crypto jar is not on the classpath. Java's own crypto is used
    * then.
    */
  val native: Option[Provider] =
    if (hasMusl) None
    else
      try {
        val _ = Class.forName(CorrettoClassName, false, getClass.getClassLoader)
        CorrettoLoader.load()
      } catch {
        case _: (ClassNotFoundException | LinkageError) => None
      }

  /**
    * Alpine has musl as its C library, and the native library is built for glibc. Loading it there
    * does not fail, but ends the whole JVM (seen with 2.6.0), so it must not even be tried.
    */
  private def hasMusl: Boolean =
    Option(File("/lib").list).exists(_.exists(_.startsWith("ld-musl-")))

  /**
    * Isolated in a nested object so referencing [[SignatureProvider]] never links ACCP unless its
    * class is actually present on the classpath.
    */
  private object CorrettoLoader {

    def load(): Option[Provider] =
      Option(AmazonCorrettoCryptoProvider.INSTANCE).filter(_.getLoadingError == null)

  }

}
