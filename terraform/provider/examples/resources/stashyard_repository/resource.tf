# SPDX-License-Identifier: Apache-2.0

# A local generic repository with overwrite rules, a quota and cleanup.
resource "stashyard_repository" "builds" {
  name        = "builds"
  format      = "generic"
  type        = "local"
  description = "CI build outputs"

  local = {
    overwrite_rules = [
      { pattern = "nightly/**", allow = true },
      { pattern = "releases/**", allow = false },
    ]
    quota = { soft_bytes = 50000000000, hard_bytes = 100000000000 }
  }

  cleanup = {
    enabled  = true
    schedule = { at = "02:00", every = "1d" }
    rules = [
      { name = "old nightlies", paths = ["nightly/**"], action = "cleanup", older_than = "30d" },
    ]
  }
}

# A remote npm repository and a virtual one in front of both.
resource "stashyard_repository" "npm_local" {
  name   = "npm-local"
  format = "npm"
  type   = "local"
}

resource "stashyard_repository" "npmjs" {
  name   = "npmjs"
  format = "npm"
  type   = "remote"
  remote = {
    url          = "https://registry.npmjs.org"
    metadata_ttl = "10m"
  }
  vulnerabilities = {
    mode       = "block"
    severities = ["critical", "high"]
    min_age    = "72h"
  }
}

resource "stashyard_repository" "npm" {
  name   = "npm"
  format = "npm"
  type   = "virtual"
  virtual = {
    members        = [stashyard_repository.npm_local.name, stashyard_repository.npmjs.name]
    default_deploy = stashyard_repository.npm_local.name
  }
}

# Cross-site replication: at the home site, a repository published to the peer site dr-west...
resource "stashyard_repository" "libs" {
  name   = "libs"
  format = "generic"
  type   = "local"
  local = {
    replication = { enabled = true, peers = ["dr-west"] }
  }
}

# ...and at dr-west, its read-only replica, pulled from the peer hq (the home site, as dr-west names it). The
# description and the upload settings are copied from the home: leave them out.
provider "stashyard" {
  alias = "dr_west"
  url   = "https://dr-west.example.org"
}

resource "stashyard_repository" "libs_replica" {
  provider = stashyard.dr_west
  name     = "libs"
  format   = "generic"
  type     = "local"
  local = {
    replica = { peer = "hq", include = ["releases/**"] }
  }
}
