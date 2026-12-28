package resourceserver.model.introspection

import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8

/**
  * The parameters of a request that is sent as a form. They can be tokens, so only the names are
  * printed.
  */
final class FormParameters private (entries: List[(String, String)]) {

  def ++(otherFormParameters: FormParameters): FormParameters =
    new FormParameters(entries ++ otherFormParameters.toList)

  private def toList: List[(String, String)] = entries

  /**
    * The body of the POST: `application/x-www-form-urlencoded` (RFC 6749 appendix B).
    */
  def render: String =
    entries
      .map((name, value) => s"${URLEncoder.encode(name, UTF_8)}=${URLEncoder.encode(value, UTF_8)}")
      .mkString("&")

  override def toString: String =
    entries.map((name, _) => name).mkString("FormParameters(", ", ", ")")

}

object FormParameters {
  def apply(entries: (String, String)*): FormParameters = new FormParameters(entries.toList)
}
