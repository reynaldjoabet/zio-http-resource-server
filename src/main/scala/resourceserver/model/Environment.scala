package resourceserver.model

enum Environment derives CanEqual {

  /**
    * The default, because a deployment that forgets the setting needs the checks.
    */
  case Production
  case Development

}
