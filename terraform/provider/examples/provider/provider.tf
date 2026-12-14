# SPDX-License-Identifier: Apache-2.0

terraform {
  required_providers {
    stashyard = {
      source = "infinitedepo/stashyard"
    }
  }
}

# With an API key. url and token can also come from STASHYARD_URL and STASHYARD_TOKEN.
provider "stashyard" {
  url   = "https://registry.example.org"
  token = var.stashyard_token
}

variable "stashyard_token" {
  type      = string
  sensitive = true
}
