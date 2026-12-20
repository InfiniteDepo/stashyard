---
title: "Configuration as code"
description: "Declare Stashyard users, groups, repositories, permissions, CI trust rules and settings in one YAML file, apply it with stashyard apply, export and import it."
---
# Configuration as code

One YAML (or JSON) document declares users, groups, service accounts, replication peers, repositories, permission targets, keyless
CI trust rules, artifact properties and the [settings that can change at run time](configuration.md#settings-changed-at-run-time).
Apply it at startup with `apply.file` (`STASHYARD_APPLY_FILE`), or at any time with

```sh
stashyard apply -f stashyard-config.yaml     # admin; uses the credentials from `stashyard login`
```

which calls `POST /api/v1/system/apply`. Applying is idempotent: every object in the document is created, or
replaced by its definition if it exists. Objects the document does not mention are left alone; nothing is deleted.
Unknown keys are rejected. Objects are applied in the order below and the first error stops the run, so fix it and
apply again. New groups are created before users and service accounts, and their members are set after them, so a
group may list a service account the same document declares. If a run stops partway, groups it created may stay
empty until you apply the document again. Virtual repositories are applied after the repositories they include, so one may include another; a
document whose virtual repositories include each other is refused before anything is applied. Each run is recorded in the audit log.

```yaml
users:                                   # people; never passwords, keys or tokens
  - username: alice
    displayName: Alice
    email: owner@example.com
    admin: false
    disabled: false
  - username: carol                      # an SSO or LDAP user, restored before their next sign-in
    source: oidc:corp                    # local (the default), ldap, oidc:, saml: or github:<provider>
    externalId: 00000000-0000-0000-0000-000000000002   # their id at the provider; required unless local

groups:
  - name: developers
    description: Everyone who builds software
    externalNames: [developers, 00000000-0000-0000-0000-000000000001]  # SSO group names or ids that map here
    # GitHub sign-in maps allowed orgs and teams as github:<provider>:<org>[/<team-slug>], e.g.
    # github:github:example-org/platform (see configuration.md, "Sign in with GitHub")
    members: [alice, ci-publisher]       # members added by hand; SSO members are synced at sign-in
  - name: release-bots
    tokenMaxLifetime: 30d                # API key maximum for members; the largest group value wins
    tokenDefaultLifetime: 7d             # lifetime of keys created without an expiry; capped at the maximum

serviceAccounts:                         # how-to/service-accounts.md; their keys are never declared here
  - name: ci-publisher
    displayName: CI publisher
    ownerGroup: release-bots             # cannot change once created
    disabled: false                      # a disabled account's keys and ciTrust rules do not work

replicationPeers:                        # cross-site replication peers (docs/replication.md), applied before repositories
  - name: dr-west                        # a site that replicates repositories homed here: grant it in local.replication.peers
    description: DR site, west
  - name: hq                             # the home of repositories replicated here (local.replica)
    url: https://registry.example.org
    caCert: |                            # optional: trust this PEM certificate for the url instead of the system's roots
      -----BEGIN CERTIFICATE-----        # (hq's self-signed certificate, naming its host as a SAN, or its CA)
      ...
      -----END CERTIFICATE-----
    certSha256: ""                       # optional: pin, in addition, the certificate the url presents (SHA-256, hex)
    keyFile: /run/secrets/hq-replication-key        # or key: the replication key (syr_...) hq made for this site
    linkKeyFile: /run/secrets/hq-link-key           # or linkKey: the link key hq showed; a different one starts a rotation
    # key and linkKey may be keyvault: references. Files and references are read only from the server's own file
    # (apply.file), never for a document sent to POST /api/v1/system/apply. Left out, a stored value stays.

repositories:                            # same fields as the repositories API
  - name: libs-release
    format: generic
    kind: local
    local:
      allowOverwrite: false
      overwriteRules:                    # first match wins; allowOverwrite for the rest (docs/how-to/overwrite-rules.md)
        - {pattern: "nightly/**", allow: true}
      quota: {softBytes: 80000000000, hardBytes: 100000000000}   # storage quotas (docs/how-to/storage-quotas.md)
      replication: {enabled: true, peers: [dr-west]}   # peer sites that may replicate it (docs/replication.md)
    vulnerabilities: {mode: block, severities: [critical, high]}   # overrides the global policy (docs/vulnerabilities.md)
    cleanup:                             # cleanup and retention (docs/cleanup.md)
      enabled: true
      rules:
        - {paths: ["releases/**"], action: keep}
        - {paths: ["snapshots/**"], action: cleanup, olderThan: 30d}
  - name: libs-hq
    format: generic
    kind: local
    local:
      replica: {peer: hq, repository: libs-release, exclude: ["nightly/**"]}   # a read-only copy of hq's libs-release;
                                         # its description and the local fields that shape serving are hq's, never these
  - name: upstream-files
    format: generic
    kind: remote
    anonymousRead: true                  # off by default
    remote: {url: https://files.example.org/, rateLimitWait: 5m}   # rateLimitWait: optional, see configuration.md
  - name: files
    format: generic
    kind: virtual                        # applied after local and remote repositories
    virtual: {members: [libs-release, upstream-files], defaultDeploy: libs-release}

permissions:
  - name: libs
    repositories: ["libs-*", files]      # names or patterns
    paths: []                            # optional path patterns, e.g. ["com/example/**"]
    grants:
      - {group: developers, actions: [read]}
      - {user: ci-publisher, actions: [read, deploy]}
  - name: app-builds
    builds: ["app-*"]                    # build names or patterns: who may record, promote, read and delete builds
    grants:
      - {user: ci-publisher, actions: [deploy, annotate]}
      - {everyone: true, actions: [read]}   # every signed-in user

ciTrust:
  - name: example-repo-main
    issuer: https://token.actions.githubusercontent.com
    audience: https://registry.example.org
    claims: {repository: example-org/example-repo, ref: refs/heads/main}   # glob patterns; all must match
    serviceAccount: ci-publisher
    repositories: [libs-release]         # optional narrower scope for the issued key
    readOnly: false
    tokenLifetime: 1h                    # 1m to 12h

settings:                                # override the configuration on every node, like the portal does
  vulnerabilityPolicy: {mode: block, severities: [critical, high]}
  tokenPolicy: {maxLifetime: 90d, defaultLifetime: 30d, allowNonExpiring: false}
  buildRetention:                        # delete old builds; see how-to/builds.md#build-retention
    rules:
      - {builds: ["release-*"], action: keep}
      - {builds: ["nightly-*"], keepLatest: 10, deleteArtifacts: true}

artifactProperties:                      # applied last; see properties.md
  - repository: libs-release
    path: app/1.0/app.jar
    properties: {qa: passed, build.number: "42"}   # replaces every property of the artifact
```

A user's `source` and `externalId` cannot change, nor can a service account become a user. A new local user has no
password: set one with `PUT /api/v1/users/{name}/password`, in the portal, or with `stashyard admin reset-password`.
Applying never changes an existing user's password. A document that would demote or disable the last enabled admin
is refused. An SSO or LDAP user declared here is linked to their account at the provider by `source` and
`externalId` on their next sign-in; their SSO group memberships still come from the provider's claims.

A user whom [SCIM provisioning](how-to/scim.md) disabled stays disabled even when the document declares
`disabled: false`, or every `apply.file` at startup would undo the identity provider's decision: the result lists a
`warnings` entry for them and the audit log records `user.enable-refused`. SCIM or an admin can enable them. A
group's `members` are only the members the document manages; members that sign-ins and SCIM add are kept apart and
left alone.

A setting in the document replaces the saved value as a whole; a setting left out keeps its saved value. A change
is audited (`settings.update`, with the value before and after, as when an admin changes it in the portal);
applying the value already saved writes and records nothing. To go back to the configuration file's value, reset
the setting in the portal or with `DELETE /api/v1/system/settings/{key}`.

**A setting in `apply.file` wins on every start.** The file is applied each time a node starts, so a value an admin
saved in the portal or the API since then is replaced by the file's value (and the change is audited). If settings
should be edited in the portal, leave them out of `apply.file`; if the file should own them, treat the portal's
editors as read-only for them.

Actions are `read`, `annotate`, `deploy`, `delete`, `manage` (implies every action) and `scan-exception`; every
action implies `read`. Keep upstream passwords out of the file: set them once through the API, where they are
stored encrypted. A remote repository applied without `password` keeps the stored one, and an
[export target](how-to/export-targets.md) applied without its account key, SAS token or secret access key keeps the
stored one while its name and type stay the same.

## Export and import

`stashyard admin export` writes everything a document can declare, read through the REST API, as one document, and
`stashyard admin import` applies such a document (the same as `stashyard apply`), here or on another server:

```sh
stashyard admin export -o stashyard-config.yaml                # users, serviceAccounts, groups, repositories,
                                                               # permissions, ciTrust and artifactProperties
stashyard admin export -only groups,permissions -format json   # some sections, as JSON
stashyard admin import -f stashyard-config.yaml                # create or replace them; idempotent
```

An export holds no secrets: no passwords or password hashes, API keys, sessions or tokens, and no upstream
passwords. It leaves out what the server sets (creation times, last sign-in, SSO and SCIM group members, users SCIM created who
have not signed in yet, and of a group's SCIM mapping all but its provider and SCIM name). After an import on a
new server, set the passwords of local users and of remote repositories, and have users create new API keys.
Importing an export into the server it came from changes nothing. `artifactProperties` entries for artifacts the
server does not hold are listed as `skipped` in the result; apply the document again after uploading them.

## Repositories from the command line

`stashyard admin repos` manages repositories one at a time, and moves them between servers as a document of this
form:

```sh
stashyard admin repos list [-format yaml]
stashyard admin repos get libs-release
stashyard admin repos create libs-release -format maven -kind local -description "Our releases"
stashyard admin repos create npmjs -format npm -kind remote -upstream https://registry.npmjs.org/
stashyard admin repos create npm -format npm -kind virtual -members libs-npm,npmjs
stashyard admin repos create -f repository.yaml     # any fields of the repositories API
stashyard admin repos update npmjs -f changes.yaml  # only the fields to change, e.g. remote: {metadataTTL: 10m}
stashyard admin repos delete scratch
stashyard admin repos export -o repositories.yaml   # every repository, as a document with repositories:
stashyard admin repos import -f repositories.yaml   # create or replace them (here or on another server)
```

`update` merges the file into the repository: nested objects change field by field, lists and plain values are
replaced, and `null` removes a field; the name cannot change. `export` leaves out what the server sets (creation
times) and upstream passwords, which are never returned: an import keeps the password of a repository that already
exists, and a new one has none until you set it. `import` takes only repositories; use `stashyard apply` for a
document with other objects.

