# SPDX-License-Identifier: Apache-2.0

resource "stashyard_setting" "key_policy" {
  key = "tokenPolicy"
  token_policy = {
    max_lifetime     = "180d"
    default_lifetime = "30d"
  }
}

resource "stashyard_setting" "vulnerability_policy" {
  key = "vulnerabilityPolicy"
  vulnerability_policy = {
    mode       = "block"
    severities = ["critical", "high"]
    min_age    = "72h"
  }
}

# Build retention (docs/how-to/builds.md#build-retention): the first rule matching a build's name decides.
resource "stashyard_setting" "build_retention" {
  key = "buildRetention"
  build_retention = {
    schedule = { at = "03:00", every = "1d" }
    rules = [
      { builds = ["release-*"], action = "keep" },
      {
        name        = "nightlies"
        builds      = ["nightly-*", "app-*"]
        older_than  = "30d"
        keep_latest = 10
        exclude     = { promotion_status = ["released"], properties = { retain = "true" } }
      },
    ]
  }
}
