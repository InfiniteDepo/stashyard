# SPDX-License-Identifier: Apache-2.0

resource "stashyard_user" "alice" {
  username     = "alice"
  display_name = "Alice Example"
  email        = "owner@example.com"
  password     = var.alice_password
}

# A service account, owned by a group whose members manage its keys.
resource "stashyard_user" "ci" {
  username    = "ci-publisher"
  kind        = "service"
  owner_group = "platform"
}

variable "alice_password" {
  type      = string
  sensitive = true
}
