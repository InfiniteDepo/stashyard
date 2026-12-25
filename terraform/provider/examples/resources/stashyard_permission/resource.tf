# SPDX-License-Identifier: Apache-2.0

resource "stashyard_permission" "npm_publish" {
  name         = "npm-publish"
  repositories = ["npm-*"]
  grants = [
    { group = "platform", actions = ["read", "deploy", "delete"] },
    { user = "ci-publisher", actions = ["read", "deploy"] },
  ]
}

# Build names (docs/how-to/builds.md#permissions): who may record, promote and read the builds of a pipeline.
resource "stashyard_permission" "app_builds" {
  name   = "app-builds"
  builds = ["app-*"]
  grants = [
    { user = "ci-publisher", actions = ["deploy", "annotate"] },
    { group = "developers", actions = ["read"] },
    { everyone = true, actions = ["read"] }, # every signed-in user, never anonymous callers
  ]
}
