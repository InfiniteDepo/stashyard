---
title: "Air-gapped and offline package mirrors with Stashyard"
description: "Run Stashyard as the only way into a restricted network, or fully offline: caching mirrors, replicas fed from a DMZ, offline OSV and Trivy vulnerability data."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Air-gapped and offline mirrors

Stashyard is a free, Apache-2.0, self-hosted artifact repository that works without internet access: its
vulnerability gate reads advisory data from local files, and its repositories serve whatever they hold with no
upstream. This page shows three layouts, from a network whose clients reach only Stashyard to an installation with
no connection at all.

## 1. Clients reach only Stashyard

The most common "air gap": build machines and servers have no internet access, and Stashyard, in a DMZ or with a
firewall rule of its own, is the one host allowed to reach the public registries. Every format's remote repository
caches what clients ask for, and the [vulnerability gate](../vulnerabilities.md) blocks known-vulnerable and
malicious packages before they enter the network.

```yaml
repositories:
  - {name: npmjs, format: npm, kind: remote, remote: {url: https://registry.npmjs.org}}
  - {name: pypi-org, format: pypi, kind: remote, remote: {url: https://pypi.org}}
  - {name: central, format: maven, kind: remote, remote: {url: https://repo.maven.apache.org/maven2}}
  - {name: hub, format: docker, kind: remote, remote: {url: https://registry-1.docker.io}}
  - name: npm
    format: npm
    kind: virtual
    virtual: {members: [npmjs]}
    vulnerabilities:
      mode: block
      severities: [critical, high]
      minAge: 72h                    # refuse versions published in the last three days
```

Clients are configured as each [format page](../formats/npm.md) shows; nothing on them needs internet access.

## 2. An inner site fed from a DMZ

When the inner network may open connections only to a host in the DMZ, run two Stashyard installations:

- **DMZ site:** remote repositories to the public registries, as above, plus local repositories for what you
  approve or build.
- **Inner site:** remote repositories whose upstream is the DMZ site's repository URL (a remote's upstream can be any
  registry of the format, Stashyard included), and read-only [replicas](../replication.md) of the DMZ site's local
  repositories. A replica pulls from its home and needs only outbound access to it.

```yaml
# Inner site: the DMZ site as a replication peer, a replica of its "approved" repository, and a remote of its npm.
replicationPeers:
  - name: dmz
    url: https://dmz-registry.example.org
    keyFile: /run/secrets/dmz-replication-key      # the replication key (syr_...) the DMZ site made for this site
    linkKeyFile: /run/secrets/dmz-link-key
repositories:
  - name: approved
    format: generic
    kind: local
    local:
      replica: {peer: dmz, repository: approved}
  - name: npm
    format: npm
    kind: remote
    remote: {url: https://dmz-registry.example.org/npm/npm/}
```

At the DMZ site, `approved` is a local repository with `local.replication: {enabled: true, peers: [inner]}`.
`keyFile` and `linkKeyFile` are read only from the node's own `apply.file`, not from a document sent with
`stashyard apply`. Pairing the sites is described in the [replication runbook](../replication-runbook.md).

## 3. Fully offline

With no connection at all, load content into local repositories from transfer media, with each format's own client
or plain HTTP: `docker push`, `npm publish`, `mvn deploy`, `twine upload`, or `curl -T` for
[generic files](../formats/generic.md). Then keep the vulnerability data current the same way.

**OSV advisories.** Copy the OSV exports (`<ecosystem>/all.zip`) to a directory on every node, or import them
through the API:

```yaml
vulnerabilities:
  osv:
    url: file:///var/lib/stashyard/osv     # or "" and: stashyard admin vuln import -feed npm -f npm-all.zip
```

```sh
stashyard admin vuln status    # feeds, advisory counts, last refresh and errors
```

The exports include the OpenSSF [known malicious packages](../vulnerabilities.md#known-malicious-packages), so
malware blocking works offline too.

**Trivy image scans.** On a connected machine run `trivy image --download-db-only --cache-dir ./trivy-cache`, copy
the directory to every node, and set:

```yaml
vulnerabilities:
  trivy:
    cacheDir: /var/lib/stashyard/trivy-cache
    offline: true
```

or run a Trivy server inside the network (`vulnerabilities.trivy.server`). The optional Trivy DB advisory source
has an offline mode too ([air-gapped Trivy DB](../vulnerabilities.md#air-gapped-trivy-db)).

## Keeping the same setup on every site

Users, groups, permissions and policies are not replicated. Keep them in one
[configuration as code](../config-as-code.md) file applied at every site, or manage them with the
[Terraform provider](../terraform-provider.md).
