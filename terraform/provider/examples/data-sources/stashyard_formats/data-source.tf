# SPDX-License-Identifier: Apache-2.0

data "stashyard_formats" "all" {}

output "formats_with_version_policy" {
  value = [for f in data.stashyard_formats.all.formats : f.name if contains(f.features, "local.versionPolicy")]
}
