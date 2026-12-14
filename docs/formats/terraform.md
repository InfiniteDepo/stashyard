---
title: "Terraform: private module registry and provider mirror"
description: "A private Terraform module registry and provider network mirror with Stashyard: terraform init installs modules and providers through it, cached and versioned."
---
# Terraform modules and providers

Terraform modules are served through the module registry protocol, and providers through the provider network
mirror protocol. `terraform init` installs both from the server. It is tested with Terraform 1.17. Modules and
providers are uploaded with a plain HTTP `PUT`. OpenTofu speaks the same protocols.

Terraform only talks to registries and mirrors over https, and finds a module registry by host name alone. So
the server must be reachable over https at its own host name (behind a TLS-terminating load balancer, for
example), and service discovery is served at the root: `/.well-known/terraform.json` names the module registry
at `/terraform/v1/modules/`. A module address names the repository before the namespace, separated by `__`:

```hcl
module "app" {
  source  = "registry.example.org/tf__example-org/app/aws"   # <host>/<repository>__<namespace>/<name>/<system>
  version = "1.0.0"
}
```

Providers come from a repository's network mirror at `/terraform/<repository>/providers/`, set in the CLI
configuration (`~/.terraformrc`, or the file `TF_CLI_CONFIG_FILE` names):

```hcl
provider_installation {
  network_mirror {
    url = "https://registry.example.org/terraform/tf/providers/"
  }
}
```

| Kind | Behaviour |
| --- | --- |
| local | Upload, delete and download of module archives and provider builds. Version lists are generated from the stored files. A file is immutable unless `local.allowOverwrite` is `true`: uploading a different file for the same version is refused with `409`, while the same file again succeeds, so a retried upload works. `local.maxUploadSize` caps a file. |
| remote | A cache of an upstream registry (`https://registry.terraform.io`, `https://registry.opentofu.org` or a private registry speaking the module and provider registry protocols). Version lists are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down. Each module archive and provider build is fetched once and kept. |
| virtual | Merges the members' version lists, locals first. A module or provider that a local member hosts is served from local members only (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"tf-local","format":"terraform","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"tf-remote","format":"terraform","kind":"remote",
  "remote":{"url":"https://registry.terraform.io"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"tf","format":"terraform","kind":"virtual",
  "virtual":{"members":["tf-local","tf-remote"],"defaultDeploy":"tf-local"}}'
```

A remote's URL is the upstream registry's root (where its `/.well-known/terraform.json` is). The services it
names (`modules.v1`, `providers.v1`) must be on the same host and scheme. A private registry authenticates with
`remote.username` and `remote.password` (HTTP basic auth), or with `remote.password` alone as a bearer token.
`remote.include` and `remote.exclude` match `modules/<namespace>/<name>/<system>/` and
`providers/<host>/<namespace>/<type>/` (`modules/example-org/**`).

A remote mirrors the providers of its own registry only: through it, `registry.terraform.io/hashicorp/random`
comes from a remote of `https://registry.terraform.io`, and a provider of another host is not found.

### Archives on other hosts

Registries point downloads elsewhere: a module version at a git repository or an archive, a provider build at a
release site (`releases.hashicorp.com`, or GitHub for most others). A remote fetches files only from its upstream's
host and the hosts in `remote.fileHosts`. For `registry.terraform.io` the defaults are `github.com`,
`codeload.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` and
`releases.hashicorp.com`; for `registry.opentofu.org` the same without `releases.hashicorp.com`. From another host a
file gets none of the remote's credentials and is never fetched over plain http from an https upstream.

- A module whose package is a GitHub repository at a ref (`git::https://github.com/<owner>/<repo>?ref=<ref>`, with
  an optional `//<subdir>`) is cached as GitHub's tarball of that ref. Its download answer names the tarball's
  top-level directory, so the server fetches the tarball when Terraform first asks where the module is.
- A module whose package is an archive over http(s) is cached as it is.
- Other packages (other git hosts, a git address without a ref, S3, GCS, Mercurial) cannot be cached and answer
  `502`.
- A provider build must match the SHA-256 its registry lists; a build that does not is refused with `502` and not
  kept. The server does not check the registry's GPG signature of the checksums; Terraform installing from a
  network mirror does not either, so trust in the remote's upstream is what vouches for a build.

## Authentication

Repositories are private unless `anonymousRead` is set. Terraform sends the credentials in its CLI configuration
for a host with registry and mirror requests:

```hcl
credentials "registry.example.org" {
  token = "<API key>"
}
```

Module archives are downloaded by a different part of Terraform that reads `~/.netrc` instead (`machine
registry.example.org login <user> password <API key>`). Terraform before 1.17 sends no credentials when it downloads
a provider build from a network mirror; with an older Terraform, set `anonymousRead` on the repository it mirrors
from.

## Upload

Upload a module as a `.tar.gz` or `.zip` of its files, at its namespace, name, system and version:

```sh
curl -f -u "$USER:$API_KEY" -T app.tar.gz https://registry.example.org/terraform/tf/modules/example-org/app/aws/1.0.0.tar.gz
```

Upload a provider build under the host, namespace and type of the address it is installed by
(`registry.example.org/example-org/widget` below), named as Terraform names its archives
(`terraform-provider-<type>_<version>_<os>_<arch>.zip`). `?protocols=5.0` (or `6.0`) records the plugin protocols
it speaks:

```sh
curl -f -u "$USER:$API_KEY" -T terraform-provider-widget_1.0.0_linux_amd64.zip \
  https://registry.example.org/terraform/tf/providers/registry.example.org/example-org/widget/terraform-provider-widget_1.0.0_linux_amd64.zip
```

Versions are semantic versions. Registry names are case-insensitive: namespaces, names, systems, hosts and types
are stored lowercase (as `remote.include` and `remote.exclude` see them), whatever case an address or upload uses.
Delete a module version or a provider build with `DELETE` on the same path.

## Mixing local and remote packages

When a virtual repository has a local member that hosts a module (any version of it) or a provider, the remote
members' versions of it are left out of the merged version lists, and their files are not fetched. This holds
whatever the caller may read, and through nested virtual repositories. It stops an upstream from serving a
higher-versioned module or provider in the place of a private one (dependency confusion).

## Storage layout

```
modules/<namespace>/<name>/<system>/<version>.tar.gz              a module archive (or .zip)
providers/<host>/<namespace>/<type>/terraform-provider-...zip     a provider build
_terraform/discovery.json                                         a remote's cached service discovery
_terraform/modules/<namespace>/<name>/<system>/versions.json      a remote's cached module versions
_terraform/modules/.../<version>.get.json                         a remote's cached download answer
_terraform/providers/<namespace>/<type>/...                       a remote's cached provider versions and builds' details
```

A module archive's package URL is `pkg:terraform/<namespace>/<name>@<version>?system=<system>`, a provider build's
`pkg:terraform/<namespace>/<type>@<version>?registry=<host>&os=<os>&arch=<arch>`. OSV has no Terraform ecosystem,
so the vulnerability gate does not check them. Cleanup rules order their versions as semantic versions per folder
(a module's system, a provider's registry), and never delete a remote's cached documents.

## Compatibility notes

- The provider registry protocol (`providers.v1`) is not served: a provider address names its registry's host,
  which Terraform would contact directly, so providers come through the network mirror protocol instead.
- `terraform login` is not supported; write the token into the CLI configuration.
- A version that several members of a virtual repository have is listed once and served from the first of them.
