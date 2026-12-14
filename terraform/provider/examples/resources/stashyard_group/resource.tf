# SPDX-License-Identifier: Apache-2.0

resource "stashyard_group" "platform" {
  name               = "platform"
  description        = "Platform team"
  members            = ["alice"]
  external_names     = ["platform-engineers"]
  token_max_lifetime = "90d"
}
