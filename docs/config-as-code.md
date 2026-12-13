# Configuration as code

One YAML (or JSON) document declares groups, service accounts, repositories, permission targets, keyless CI
trust rules and the [settings that can change at run time](configuration.md#settings-changed-at-run-time). Apply it at startup with `apply.file` (`STASHYARD_APPLY_FILE`), or at any time with

```sh
stashyard apply -f stashyard-config.yaml     # admin; uses the credentials from `stashyard login`
```

which calls `POST /api/v1/system/apply`. Applying is idempotent: every object in the document is created, or
replaced by its definition if it exists. Objects the document does not mention are left alone; nothing is deleted.
Unknown keys are rejected. Objects are applied in the order below and the first error stops the run, so fix it and
apply again. Virtual repositories are applied after the repositories they include, so one may include another; a
document whose virtual repositories include each other is refused before anything is applied. Each run is recorded in the audit log.

```yaml
groups:
  - name: developers
    description: Everyone who builds software
    externalNames: [developers, 00000000-0000-0000-0000-000000000001]  # SSO group names or ids that map here
    members: [alice]                     # local members; SSO members are synced at sign-in
  - name: release-bots
    tokenMaxLifetime: 30d                # API key maximum for members; the largest group value wins

serviceAccounts:
  - name: ci-publisher
    displayName: CI publisher
    ownerGroup: release-bots             # cannot change once created

repositories:                            # same fields as the repositories API
  - name: libs-release
    format: generic
    kind: local
    local: {allowOverwrite: false}
    vulnerabilities: {mode: block, severities: [critical, high]}   # overrides the global policy (docs/vulnerabilities.md)
    cleanup:                             # cleanup and retention (docs/cleanup.md)
      enabled: true
      rules:
        - {paths: ["releases/**"], action: keep}
        - {paths: ["snapshots/**"], action: cleanup, olderThan: 30d}
  - name: upstream-files
    format: generic
    kind: remote
    anonymousRead: true                  # off by default
    remote: {url: https://files.example.org/}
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
```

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
stored encrypted. A remote repository applied without `password` keeps the stored one.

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

