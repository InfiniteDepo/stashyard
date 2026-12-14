# SPDX-License-Identifier: Apache-2.0

data "stashyard_repository" "npm" {
  name = "npm"
}

output "npm_members" {
  value = data.stashyard_repository.npm.virtual_members
}
