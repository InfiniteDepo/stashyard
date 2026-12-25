# SPDX-License-Identifier: Apache-2.0

data "stashyard_groups" "all" {}

output "group_members" {
  value = { for g in data.stashyard_groups.all.groups : g.name => g.members }
}
