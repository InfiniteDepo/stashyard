# SPDX-License-Identifier: Apache-2.0

data "stashyard_system_info" "server" {}

output "stashyard_version" {
  value = data.stashyard_system_info.server.version
}
