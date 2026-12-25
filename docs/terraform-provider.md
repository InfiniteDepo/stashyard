---
title: "Terraform and OpenTofu provider"
description: "Manage Stashyard repositories, users, groups, permissions and CI trust with the Terraform and OpenTofu provider: plans, state, imports and examples for each."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Terraform and OpenTofu provider

The `stashyard` provider manages a server through the [REST API](api.md), as an alternative to
[configuration as code](config-as-code.md): plans show what changes, state tracks what Terraform created, and the
same files work with Terraform and OpenTofu.

```hcl
terraform {
  required_providers {
    stashyard = { source = "infinitedepo/stashyard" }
  }
}

provider "stashyard" {
  url = "https://registry.example.org" # or STASHYARD_URL
  # token = ...                        # or STASHYARD_TOKEN; or username and password
}

resource "stashyard_repository" "npm_local" {
  name   = "npm-local"
  format = "npm"
  type   = "local"
}
```

Resources: `stashyard_repository` (local, remote and virtual, with overwrite rules, quotas, export targets, cleanup,
a vulnerability policy and [cross-site replication](replication.md)), `stashyard_user`, `stashyard_group`, `stashyard_permission`, `stashyard_api_token`,
`stashyard_service_account_token`, `stashyard_webhook`, `stashyard_ci_trust`, `stashyard_vulnerability_exception`
and `stashyard_setting`. Data sources: `stashyard_repository`, `stashyard_repositories`, `stashyard_user`,
`stashyard_users`, `stashyard_group`, `stashyard_groups`, `stashyard_permission`, `stashyard_formats` and
`stashyard_system_info`. Every resource can be
imported.

`stashyard_permission` manages [build-name permissions](how-to/builds.md#permissions) too: `builds` lists build
names or patterns, and a grant may go to `everyone = true` (every signed-in user) instead of a user or a group. A
target may set `repositories`, `builds` or both. `stashyard_setting` with `key = "buildRetention"` manages
[build retention](how-to/builds.md#build-retention):

```hcl
resource "stashyard_permission" "app_builds" {
  name   = "app-builds"
  builds = ["app-*"]
  grants = [
    { user = "ci-publisher", actions = ["deploy", "annotate"] },
    { everyone = true, actions = ["read"] },
  ]
}

resource "stashyard_setting" "build_retention" {
  key = "buildRetention"
  build_retention = {
    rules = [
      { builds = ["release-*"], action = "keep" },
      { builds = ["nightly-*"], older_than = "30d", keep_latest = 10 },
    ]
  }
}
```

To bring the upgrade's `default-builds` target under Terraform, import it (`terraform import
stashyard_permission.default_builds default-builds`) into a resource with `builds = ["**"]` and its `everyone`
grant, then narrow it there.

The reference, with an example of each, is generated from the provider's schema:
[terraform/provider/docs](https://github.com/InfiniteDepo/stashyard/tree/main/terraform/provider/docs).

## Install

Provider releases are tagged `provider/vX.Y.Z` (semver, separate from the server's versions); each attaches the
provider zips, `SHA256SUMS` and its GPG signature to its GitHub release. Until the provider is in the public
registries, install it from a mirror: a directory laid out as
`<dir>/registry.terraform.io/infinitedepo/stashyard/<zips>` (`filesystem_mirror`), or a Stashyard
[Terraform repository](formats/terraform.md), which serves uploaded provider builds as a network mirror:

```hcl
provider_installation {
  network_mirror {
    url     = "https://registry.example.org/terraform/tf/providers/"
    include = ["registry.terraform.io/infinitedepo/stashyard"]
  }
  direct {
    exclude = ["registry.terraform.io/infinitedepo/stashyard"]
  }
}
```

## Behaviour

- Secrets (passwords, remote and export target secrets, webhook secrets) are sensitive and stored in the Terraform
  state; protect the state accordingly. The server never returns them: a change made outside Terraform is not
  detected, a secret cleared outside Terraform is set again by the next apply, and an import leaves them empty.
- API keys cannot be changed: a change replaces the key; a change to `rotate_when` rotates it (a new secret). The
  secret is in the state, marked sensitive. Removing `repositories`, `read_only = true` or `never_expires = true`
  from a key's configuration also replaces it, with a key the server limits as it decides (an imported key, once an
  apply has updated it). Keys created by the provider's first version have no record of their configuration yet:
  for them this applies after their next create or update.
- An expired API key is replaced by the next apply, which also revokes it, from five minutes after its `expires_at`
  (allowing for a difference between the client's and the server's clocks). To get a new secret before a key expires,
  change `rotate_when` on a schedule, for example from a `time_rotating` resource (hashicorp/time) with a rotation
  shorter than `expires_in`.
- A vulnerability exception that has expired, or whose `expires_at` is set in the past, gets a warning and no change
  until `expires_at` moves to the future (which replaces it and deletes the expired one) or the resource is removed.
  A new exception with an `expires_at` in the past is refused.
- A repository or permission target update replaces the server's definition, but keeps the fields the provider
  does not manage (fields of a newer server, say): the provider reads the definition first and sends them back
  unchanged. Every field the
  provider manages is set as the configuration says, and cleared when the configuration leaves it out.
- [Replication](replication.md): `local.replication` makes a repository the home of replication, granted to peer
  sites; `local.replica` makes it a read-only replica of a repository at a peer site. The peers themselves and
  their keys are made with the CLI or the API. A replica's description, `allow_overwrite`, `overwrite_rules`,
  `max_upload_size`, `version_policy` and `distribution` are copied from its home and kept by the server on every
  update: leave them out of the configuration (setting one is refused), and the state shows the home's values
  without planning a change. Changing a replica's `peer`, `repository`, `include` or `exclude` is made in place
  and starts the replica again from a snapshot of its home. A replica stays one: removing `local.replica` replaces
  the repository with an ordinary one, deleting the replica's artifacts (`lifecycle { prevent_destroy = true }`
  guards against it).
- Values the server writes differently but that mean the same, such as `10m` and `10m0s` or `30d` and `720h0m0s`,
  are no change.
- An import has no configuration to compare with, so it reads values back as the server writes them: durations in
  the server's spelling (`build_retention` periods such as `1d` for `24h`, `720h0m0s` for `30d` elsewhere), and an
  empty `repositories`, `paths` or `builds` as unset. Where the configuration spells such a value differently or sets
  `= []`, the first plan after the import shows an update that changes nothing on the server; after it, plans are
  empty.
- The plan refuses what the server would refuse at apply, where the values are known: a permission target with
  neither `repositories` nor `builds`, `paths` without `repositories`, a grant without exactly one of `user`,
  `group` and `everyone`, a build retention `keep` rule with criteria, exclusions or `delete_artifacts`, and a
  delete rule with neither `older_than` nor `keep_latest`. A grant with `everyone = true` that includes `deploy`,
  `delete` or `manage` plans with a warning, so that a grant to every signed-in user is not added by accident.
- Requests answered with 429 are retried, honouring `Retry-After` (`max_retries`); 503 is retried for everything
  but creates, which may have been saved before the answer. Errors carry the server's
  request ID, which finds the details in the server log.

## Not covered yet

Sign-in providers (SAML, OIDC, LDAP, GitHub) are node configuration without an admin API, and SCIM tokens and group
links come with SCIM provisioning; neither has a resource yet.
