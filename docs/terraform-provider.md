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

Resources: `stashyard_repository` (local, remote and virtual, with overwrite rules, quotas, export targets, cleanup
and a vulnerability policy), `stashyard_user`, `stashyard_group`, `stashyard_permission`, `stashyard_api_token`,
`stashyard_service_account_token`, `stashyard_webhook`, `stashyard_ci_trust`, `stashyard_vulnerability_exception`
and `stashyard_setting`. Data sources: `stashyard_repository`, `stashyard_repositories`, `stashyard_user`,
`stashyard_group`, `stashyard_permission`, `stashyard_formats` and `stashyard_system_info`. Every resource can be
imported.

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
- Values the server writes differently but that mean the same, such as `10m` and `10m0s` or `30d` and `720h0m0s`,
  are no change.
- Requests answered with 429 are retried, honouring `Retry-After` (`max_retries`); 503 is retried for everything
  but creates, which may have been saved before the answer. Errors carry the server's
  request ID, which finds the details in the server log.

## Not covered yet

Sign-in providers (SAML, OIDC, LDAP, GitHub) are node configuration without an admin API, and SCIM tokens and group
links come with SCIM provisioning; neither has a resource yet.
