# SPDX-License-Identifier: Apache-2.0

resource "stashyard_user" "ci" {
  username    = "ci-publisher"
  kind        = "service"
  owner_group = "platform"
}

resource "stashyard_service_account_token" "ci" {
  service_account = stashyard_user.ci.username
  name            = "github-actions"
  repositories    = ["npm-local"]
  expires_in      = "30d"

  # A replaced service account loses its keys: make a new key in the same apply.
  lifecycle {
    replace_triggered_by = [stashyard_user.ci]
  }
}
