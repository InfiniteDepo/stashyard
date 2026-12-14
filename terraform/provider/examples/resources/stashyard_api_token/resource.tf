# SPDX-License-Identifier: Apache-2.0

# A key of the account the provider signs in with, rotated each quarter.
resource "stashyard_api_token" "deploy" {
  name         = "deploy"
  repositories = ["builds"]
  expires_in   = "90d"
  rotate_when  = { quarter = "2026-Q4" }
}

output "deploy_key" {
  value     = stashyard_api_token.deploy.secret
  sensitive = true
}
