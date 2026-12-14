# SPDX-License-Identifier: Apache-2.0

# A global webhook; the server generates the signing secret.
resource "stashyard_webhook" "audit" {
  url         = "https://registry.example.org/hooks/stashyard"
  events      = ["artifact.deleted", "user.disabled"]
  description = "Audit feed"
}

# A webhook of one repository, with its own secret.
resource "stashyard_webhook" "builds" {
  repository = "builds"
  url        = "https://registry.example.org/hooks/builds"
  events     = ["artifact.uploaded"]
  secret     = var.webhook_secret
}

variable "webhook_secret" {
  type      = string
  sensitive = true
}
