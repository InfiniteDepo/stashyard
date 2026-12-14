# SPDX-License-Identifier: Apache-2.0

resource "stashyard_service_account_token" "ci" {
  service_account = "ci-publisher"
  name            = "github-actions"
  repositories    = ["npm-local"]
  expires_in      = "30d"
}
