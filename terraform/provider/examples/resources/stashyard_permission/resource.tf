# SPDX-License-Identifier: Apache-2.0

resource "stashyard_permission" "npm_publish" {
  name         = "npm-publish"
  repositories = ["npm-*"]
  grants = [
    { group = "platform", actions = ["read", "deploy", "delete"] },
    { user = "ci-publisher", actions = ["read", "deploy"] },
  ]
}
