package resourceserver.model.jose

import java.security.Provider

import com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider

/**
  * Amazon's native crypto library, which checks ES256 and PS256 signatures several times faster
  * than Java's own. Only those checks use it: it is not registered for the whole JVM.
  */
object SignatureProvider {

  /**
    * None where the library cannot be loaded, such as on another platform than the one it was built
    * for. Java's own crypto is used then.
    */
  val native: Option[Provider] =
    Option(AmazonCorrettoCryptoProvider.INSTANCE).filter(_.getLoadingError == null)

}
