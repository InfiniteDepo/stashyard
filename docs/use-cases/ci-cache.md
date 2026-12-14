---
title: "CI dependency cache for GitHub Actions and GitLab CI with Stashyard"
description: "Cache npm, PyPI, Maven and Docker dependencies for GitHub Actions and GitLab CI in Stashyard, with keyless sign-in from each job's OIDC token, no stored secret."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# CI cache for GitHub Actions and GitLab

Stashyard is a free, Apache-2.0, self-hosted artifact repository that works well as the dependency cache of a CI
system. Jobs install npm, PyPI, Maven and other packages and pull container images through Stashyard virtual
repositories, so each dependency is downloaded from the internet once and then served from storage close to your
runners, and builds keep working when a public registry is slow, rate-limited or down. With keyless CI, jobs sign in
with their own OIDC token, so no registry password is stored in the CI system.

The cache helps most with self-hosted runners in the same network as Stashyard. Cloud-hosted runners still gain
the vulnerability gate and independence from upstream outages, but download from Stashyard over the internet.

## Repositories

One virtual repository per format, each combining a remote cache of the public registry with a local repository
for your own packages:

```yaml
repositories:
  - {name: npmjs, format: npm, kind: remote, remote: {url: https://registry.npmjs.org}}
  - {name: npm-local, format: npm, kind: local}
  - {name: npm, format: npm, kind: virtual, virtual: {members: [npm-local, npmjs], defaultDeploy: npm-local}}
  - {name: pypi-org, format: pypi, kind: remote, remote: {url: https://pypi.org}}
  - {name: pypi-local, format: pypi, kind: local}
  - {name: pypi, format: pypi, kind: virtual, virtual: {members: [pypi-local, pypi-org], defaultDeploy: pypi-local}}
  - {name: central, format: maven, kind: remote, remote: {url: https://repo.maven.apache.org/maven2}}
  - {name: maven-local, format: maven, kind: local}
  - {name: maven, format: maven, kind: virtual, virtual: {members: [maven-local, central], defaultDeploy: maven-local}}

groups:
  - {name: release-bots, description: Owns the CI service account and its keys}

serviceAccounts:
  - {name: ci, displayName: CI jobs, ownerGroup: release-bots}

permissions:
  - name: ci-read
    repositories: ["*"]
    grants:
      - {user: ci, actions: [read]}
```

API keys work as the password of HTTP basic auth with any username, so `ci` below is only a label. Give the service
account `deploy` on the local repositories its jobs publish to, and a trust rule without `readOnly` for those jobs. See
[service accounts](../how-to/service-accounts.md) and [configuration as code](../config-as-code.md).

## Keyless sign-in

A [CI trust rule](../configuration.md#keyless-ci) lets a job exchange its OIDC token for a short-lived key of the
service account. Rules match the token's issuer, audience and claims:

```yaml
ciTrust:
  - name: github-example-repo
    issuer: https://token.actions.githubusercontent.com
    audience: https://registry.example.org
    claims: {repository: example-org/example-repo}
    serviceAccount: ci
    readOnly: true
    tokenLifetime: 1h
  - name: gitlab-example-repo
    issuer: https://gitlab.example.com            # your GitLab instance
    audience: https://registry.example.org
    claims: {project_path: example-org/example-repo}
    serviceAccount: ci
    readOnly: true
    tokenLifetime: 1h
```

### GitHub Actions

```yaml
permissions:
  id-token: write   # lets the job request an OIDC token
  contents: read

jobs:
  build:
    runs-on: self-hosted
    env:
      STASHYARD_URL: https://registry.example.org
    steps:
      - uses: actions/checkout@v5
      - name: Stashyard key from the job's OIDC token
        run: |
          set -euo pipefail
          oidc=$(curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$STASHYARD_URL" | jq -r .value)
          key=$(jq -n --arg t "$oidc" '{token: $t}' | curl -sSf -H 'Content-Type: application/json' \
            -d @- "$STASHYARD_URL/api/v1/auth/ci/token" | jq -r .token)
          echo "::add-mask::$key"
          echo "STASHYARD_API_KEY=$key" >> "$GITHUB_ENV"
      - name: Install through Stashyard
        run: |
          printf '%s\n' "registry=$STASHYARD_URL/npm/npm/" \
            "//registry.example.org/npm/npm/:_authToken=\${STASHYARD_API_KEY}" > .npmrc
          npm ci
          pip install --index-url "https://ci:$STASHYARD_API_KEY@registry.example.org/pypi/pypi/simple/" -r requirements.txt
```

### GitLab CI

```yaml
build:
  id_tokens:
    STASHYARD_OIDC:
      aud: https://registry.example.org
  variables:
    STASHYARD_URL: https://registry.example.org
  script:
    - >-
      export STASHYARD_API_KEY=$(jq -n --arg t "$STASHYARD_OIDC" '{token: $t}' |
      curl -sSf -H 'Content-Type: application/json' -d @- "$STASHYARD_URL/api/v1/auth/ci/token" | jq -r .token)
    - printf '%s\n' "registry=$STASHYARD_URL/npm/npm/" "//registry.example.org/npm/npm/:_authToken=\${STASHYARD_API_KEY}" > .npmrc
    - npm ci
    - mvn -s ci-settings.xml package
```

`ci-settings.xml` points Maven at the virtual repository with the key from the environment, as
[Maven and Gradle](../formats/maven.md) shows:

```xml
<settings>
  <servers>
    <server>
      <id>stashyard</id>
      <username>ci</username>
      <password>${env.STASHYARD_API_KEY}</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>stashyard</id>
      <mirrorOf>*</mirrorOf>
      <url>https://registry.example.org/maven/maven/</url>
    </mirror>
  </mirrors>
</settings>
```

For container images, `docker login registry.example.org -u ci --password-stdin <<<"$STASHYARD_API_KEY"`, then pull
through a [Docker Hub cache](docker-hub-cache.md). Every other format's client set-up is on its
[format page](../formats/docker.md), and the portal's **Set me up** tab shows it for each repository.

## Recording what a build used

Jobs can also record [build info](../how-to/builds.md): the artifacts a build produced and the dependencies it
consumed, for promotion to a release repository later.
