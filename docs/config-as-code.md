# Configuration as code

One YAML (or JSON) document declares groups, service accounts, repositories, permission targets and keyless CI
trust rules. Apply it at startup with `apply.file` (`STASHYARD_APPLY_FILE`), or at any time with

```sh
stashyard apply -f stashyard-config.yaml     # admin; uses the credentials from `stashyard login`
```

which calls `POST /api/v1/system/apply`. Applying is idempotent: every object in the document is created, or
replaced by its definition if it exists. Objects the document does not mention are left alone; nothing is deleted.
Unknown keys are rejected. Objects are applied in the order below and the first error stops the run, so fix it and
apply again. Each run is recorded in the audit log.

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
```

Actions are `read`, `annotate`, `deploy`, `delete`, `manage` (implies every action) and `scan-exception`; every
action implies `read`. Keep upstream passwords out of the file: set them once through the API, where they are
stored encrypted. A remote repository applied without `password` keeps the stored one.
