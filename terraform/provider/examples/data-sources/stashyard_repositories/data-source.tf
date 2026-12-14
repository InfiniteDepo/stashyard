# SPDX-License-Identifier: Apache-2.0

data "stashyard_repositories" "docker_remotes" {
  format = "docker"
  type   = "remote"
}

output "docker_upstreams" {
  value = { for r in data.stashyard_repositories.docker_remotes.repositories : r.name => r.remote_url }
}
