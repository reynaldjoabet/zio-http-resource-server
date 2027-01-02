package resourceserver.config

import zio.Config

/**
  * Which inbound headers may supply the identifier used in request logs and responses.
  */
enum RequestIdSource derives CanEqual {
  case RequestId, RequestIdOrCorrelationId, Generate
}

object RequestIdSource {

  private[config] val config: Config[RequestIdSource] =
    SettingReader
      .oneOf("REQUEST_ID_SOURCE")(
        "request-id"                   -> RequestId,
        "request-id-or-correlation-id" -> RequestIdOrCorrelationId,
        "generate"                     -> Generate
      )
      .withDefault(RequestId)

}
