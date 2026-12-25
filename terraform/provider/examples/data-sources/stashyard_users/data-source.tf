# SPDX-License-Identifier: Apache-2.0

data "stashyard_users" "service_accounts" {
  kind = "service"
}

output "service_account_owners" {
  value = { for u in data.stashyard_users.service_accounts.users : u.username => u.owner_group }
}
