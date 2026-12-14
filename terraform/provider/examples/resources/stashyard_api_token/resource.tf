# SPDX-License-Identifier: Apache-2.0

# A key of the account the provider signs in with, valid for 90 days and rotated (a new secret) every 80, so it
# never expires in use. time_rotating is from the hashicorp/time provider.
resource "time_rotating" "deploy_key" {
  rotation_days = 80
}

resource "stashyard_api_token" "deploy" {
  name         = "deploy"
  repositories = ["builds"]
  expires_in   = "90d"
  rotate_when  = { rotation = time_rotating.deploy_key.id }
}

output "deploy_key" {
  value     = stashyard_api_token.deploy.secret
  sensitive = true
}
