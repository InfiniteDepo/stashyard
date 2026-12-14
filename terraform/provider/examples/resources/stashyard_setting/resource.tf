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
