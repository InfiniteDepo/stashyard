---
title: "0021. Git server with pull requests (Bitbucket DC compatible) and MCP for every repository type"
description: "ADR 0021: a Git server with pull requests and a Bitbucket DC API, one volume and Git pods per project on Kubernetes, and MCP with OAuth for all repositories."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# 0021. Git server with pull requests (Bitbucket DC compatible) and MCP for every repository type

- Status: proposed
- Date: 2026-12-16, updated 2026-12-17 (code search in version 1)

## Summary

Stashyard becomes a Git server with pull requests and a Bitbucket Data Center compatible API, to replace Bitbucket DC
(issue #118), and gains an MCP server for every repository type. This section gives the final decisions, with the
owner's answers of 2026-12-16 merged in; the rest of the record explains them.

**Decisions.**

- Local Git repositories in Bitbucket-style projects (`ENG/api`), over HTTPS and SSH (port 7999), with Bitbucket's
  permission levels, Stashyard's users, groups, SSO and API keys, and one audit log. Remote and virtual Git
  repositories, mirroring and forks are later work.
- **Kubernetes only**, 1.30 or later. VM and Docker installs keep artifacts and MCP, with no Git.
- **One volume per project**: a dynamically provisioned PVC from an operator's StorageClass, which gives the project
  a classic Azure Files NFS share in a pre-created storage account, or an EFS access point on a shared file system.
  It is created with the project's first repository, and each repository is a folder in it. Quota is per project;
  on Azure so are the bill and snapshots, while on EFS cost is a Stashyard usage report.
- A PostgreSQL advisory lock per repository serializes pushes, merges and ref updates.
- Pull requests with four merge strategies, merge checks, a protected `main`, bot accounts with a badge, and
  `.stashyard/rules.yaml` read from the target branch (falling back to the default branch), with a `devsensei.yaml`
  converter.
- A subset of the Bitbucket DC REST API 1.0, shaped as Bitbucket 10.2, the LTS, and reporting 10.2.11.
- MCP over streamable HTTP for packages, images and Git, with OAuth for interactive apps (Stashyard as resource and
  authorization server, SSO for sign-in, no Dynamic Client Registration) and API keys for bots.
- Per-project snapshots, per-repository bundle and pull-request exports, push and pull-request webhooks, and a full
  Bitbucket DC importer.
- **Code search across repositories** with Zoekt (literal, RE2 regular expressions and symbols), filtered by the
  caller's read permission before any limit, in the portal, the API and MCP; `git grep -E` stays for exact search
  of one repository at any ref.
- Sized for 200 projects and 20,000 to 60,000 repositories.

**Architecture.**

- The main Stashyard pods serve the portal, the APIs, MCP and SSH. They authenticate every request and route Git
  work, by project key, to that project's Git pods with a short-lived internal token.
- A controller in the main pods (one leader) creates, per project, a PVC, a Deployment of project Git pods, a Service
  and an HPA, under a namespaced Role, with no cluster-scoped rights, and an admission policy that limits what it may
  create. The cluster's StorageClasses provision the volumes; Stashyard calls no cloud storage API.
- Project Git pods run git on their own project's volume only, as non-root under the Restricted Pod Security Standard.
  Every pod uses one image, git on a distroless glibc base. Nothing is privileged.
- Projects scale to zero after 2 hours idle and wake on the next request; admins can pin a project warm.
- Search pods (a StatefulSet) hold the Zoekt index on their own block-volume PVCs and index each repository after a
  push, through the main pods, so indexing never wakes a sleeping project. PostgreSQL holds only the index state and
  its job queue, one small row per repository; a search outage degrades only search.
- PostgreSQL holds everything but objects, refs and the search index; project pods reach it only through the chart's
  PgBouncer. Git
  on NFSv4.1 holds those, protected by Git's lockfiles, fsync settings, `hard` mounts with `lookupcache=positive`, and the per-repository lock.

**What the owner accepts.**

- **The Azure minimum per project.** Every Azure share is billed at no less than 32 GiB, 3,000 IOPS and 100 MiB/s
  (provisioned v2), so 200 projects cost at least 6,400 GiB provisioned before any data, in at least 7 storage
  accounts that the operator creates.
- **Kubernetes only**, with no Git on VMs or Docker.
- **Cold starts of 10 to 30 s** for the first request to a sleeping project, and two hops for every Git request.
- **Git on NFSv4.1 with no prior art.** Neither GitLab nor Bitbucket supports repositories on NFSv4.1; the evidence is
  this project's own tests on each provider.
- **A daily recovery point for one repository**, from incremental bundle exports. Whole projects restore from
  snapshots on Azure, and from their repositories' bundles on EFS, where AWS Backup covers only the whole file
  system.
- **No separate EFS bill per project:** on EFS, per-project cost is Stashyard's usage report, and the quota is
  Stashyard's soft quota.
- **A search index a minute or so behind pushes**, on its own volumes (about 3 to 3.5 times the indexed text, per
  copy of the index), with Zoekt as a new dependency.

## Context

Issue #118 makes Stashyard a Git server with pull requests, to replace Bitbucket Data Center. People and AI clients
push and pull code, create branches, open and review pull requests, view diffs, add reviewers, comment, approve and
merge. The same issue adds a Model Context Protocol (MCP) server for every repository type. The owner's sixteen
decisions in #118 are fixed. This record settles how to build them; where research found a decision risky, the risk
is recorded under [Risks](#risks), and the decision is not changed. A later comment on #118 limits version 1 to
**local Git repositories**: remote (caching) and virtual Git repositories and push mirroring are
[future work](#future-work). On 2026-12-17 the owner put **code search across repositories** into version 1
([answer 16](#owner-decisions)).

The decisions, in short:

1. One share per project, created at run time, with each repository a folder in it (per-project quota, billing and
   snapshots). The owner changed this on 2026-12-16 from one share per repository; see
   [Storage](#storage-one-share-per-project).
2. Providers at launch: Azure Files (NFS) and AWS EFS, both as dynamically provisioned Kubernetes PVCs of their CSI
   drivers, mounted by per-project Git pods. No local directory or plain NFS-directory provider.
3. A PostgreSQL lock per repository serializes pushes, merges and ref updates across pods. Reads run anywhere.
4. Backups: storage-native snapshots (per project, on Azure), plus a scheduled git bundle and pull-request export (per
   repository) into an artifact repository.
5. HTTPS and SSH in v1: an SSH port, user SSH keys, host keys shared across pods, and TCP passthrough at the load
   balancer.
6. Bitbucket-style projects with keys (`ENG/api`), with permissions at project and repository level.
7. Stashyard's users, groups, LDAP, SSO and API keys. An API key is the HTTPS git password. SSH keys live on the user
   profile. One audit log.
8. Merge strategies: merge commit, squash, fast-forward only, and rebase and merge. Each repository has an allowed
   set and a default.
9. Merge checks: minimum approvals, green builds, no "needs work", and resolved tasks, all available per repository.
   A rules file in the repository adds merge and code-owner rules, like DevSensei's `devsensei.yaml` for Bitbucket.
10. That file is `.stashyard/rules.yaml`, in Stashyard's own format inspired by DevSensei, with an importer from
    `devsensei.yaml`.
11. `main` is protected by default: no force-push, no deletion, and changes only through a merged pull request.
    Admins can relax this. `rules.yaml` adds rules for other branches.
12. A subset of the Bitbucket Server/DC REST API 1.0: projects, repositories, branches, pull requests, diffs,
    comments, tasks, reviewers, approve and needs-work, merge, and build status.
13. A native Go MCP server for all repository types (packages, images and Git), speaking the current MCP spec over
    streamable HTTP, with the same authentication, permissions and HA.
14. Bot service accounts with a bot badge. Rules can require a human approval on `main` and forbid bots approving
    their own pull requests.
15. Webhooks for push and pull-request events through the existing webhook system are in v1. Forks, mirroring and a
    built-in CI runner are out of v1.
16. A full Bitbucket DC importer in v1: repositories, branches, tags, pull requests, comments, approvals and
    permissions.

**Scale target** (the owner's [answer 5](#owner-decisions)): up to **200 projects with hundreds of repositories
each, 20,000 to 60,000 repositories**. Every limit, pool and loop in this record is sized against it under
[Sizing](#sizing).

**Kubernetes only** ([answer 4](#owner-decisions)): the Git server runs only on Kubernetes, with per-project Git pods.
VM and Docker installs keep artifact repositories and MCP for them, but have no Git.

What Stashyard has today, and what this design builds on:

- **Stateless nodes** behind a load balancer without sticky sessions, PostgreSQL as the only source of truth (ADR
  0004), session-level advisory locks with fencing ([High availability](../ha.md)), and jobs claimed with
  `FOR UPDATE SKIP LOCKED` under a lease (ADR 0006).
- **Identity** (ADR 0011). Users have `kind` `user` or `service`. Groups come from SSO, SCIM or LDAP. `sy_` API keys
  can be scoped to repository names or patterns and to read-only, and they work as the password of HTTP Basic. The
  audit log is `audit_log`.
- **Webhooks** (migration 0014): a transactional outbox (`webhook_deliveries`) with signed deliveries. A webhook
  belongs to a row in `repositories` or is global.
- **Secrets** are sealed in the database with the envelope-encrypted secret box (`internal/secret`).
- **The image** is `gcr.io/distroless/static-debian12:nonroot`. It has no shell and no libc, and it runs as a
  non-root user. Trivy is copied in as a static binary (ADR 0015).
- **The Artifactory API** (ADR 0020) set the pattern for a compatibility surface: a gate that is off by default, an
  endpoint list kept exact, golden JSON written from public docs, and real clients in CI.

Package repositories (`repositories`, names `^[a-z0-9][a-z0-9._-]{0,63}$`, global namespace) and Git repositories
(namespaced by project key) are different things. Git repositories get their own tables and do not appear in
`repositories`.

## Decision

### Scope of version 1

- **In:**
  - Local Git repositories in projects, over HTTPS and SSH, on Kubernetes.
  - Pull requests with reviews, comments, tasks, build statuses, merge checks and four merge strategies.
  - Branch protection and `.stashyard/rules.yaml`.
  - The Bitbucket REST subset below.
  - MCP for every repository type, with OAuth for interactive apps and API keys for bots.
  - Push and pull-request webhooks.
  - Snapshots and bundle exports.
  - The Bitbucket DC importer.
  - Code search across repositories ([Code search](#code-search)), and `git grep` within one repository.
- **Out:**
  - **Git on VMs or Docker.** The Git server needs Kubernetes ([answer 4](#owner-decisions)). VM and Docker installs
    keep artifact repositories and MCP for them; `git.enabled` is refused at startup outside Kubernetes.
  - Forks and personal repositories (`~user`).
  - Mirroring of any kind.
  - Remote and virtual Git repositories.
  - A CI runner.
  - Git LFS inside Git repositories. The existing `gitlfs` format already serves LFS objects, and repositories point
    `lfs.url` at it, as today.
  - Commit signing by the server. Signatures in pushed commits are kept and shown.
- **The feature gate.** `git.enabled` is off by default, as `artifactory.enabled` is (ADR 0020). When it is off,
  nothing below is routed and the SSH listener is not opened. It is node configuration, because it changes routing
  and opens a port.

### Owner decisions

The owner answered every open choice on 2026-12-16 (answers 10 to 15 in the final review), and added answer 16 on
2026-12-17. The text that depends on each answer links here.

1. **EFS model.** First an EFS file system per project; replaced by answer 15, an access point per project on a
   shared file system.
2. **PVC drivers.** Isolating drivers only: Azure Files CSI and EFS CSI. `nfs.csi.k8s.io` and other
   subdirectory-style provisioners are refused at startup with a clear error.
3. **Storage unit.** One share per project on every provider, with each repository a folder in it. This changes
   decision 1, and settles the Azure cost question: the share minimum is paid per project. "Share" means the
   project's volume: an Azure share, or an EFS access point (answer 15).
4. **Runtime.** Kubernetes only, with per-project Git pods that mount only their project's PVC, and no privileged
   mount helper. See [Project Git pods](#project-git-pods).
5. **Scale target.** Up to 200 projects with hundreds of repositories each, 20,000 to 60,000 repositories. See
   [Sizing](#sizing).
6. **One image.** Git and glibc on a distroless glibc base, used by every pod. See [How Git is run](#how-git-is-run).
7. **MCP authentication.** OAuth in v1, with Stashyard as the resource server and the configured SSO/OIDC provider
   for sign-in, plus bearer API keys for headless bots (people's own keys work too). See
   [MCP authorization](#mcp-authorization).
8. **Rules branch.** `rules.yaml` is read from the pull request's target branch, falling back to the default branch.
9. **Bitbucket version.** The current Bitbucket Data Center LTS, pinned to an exact release: **10.2.11**. See
   [The Bitbucket DC REST API subset](#the-bitbucket-dc-rest-api-subset).
10. **Azure shares.** Classic Azure Files NFS shares, which AKS mounts with the Azure Files CSI driver, in storage
    accounts the operator creates; no dependency on `Microsoft.FileShares`. See
    [Storage](#storage-one-share-per-project).
11. **PostgreSQL connections.** The Helm chart ships PgBouncer in transaction mode for project pods, with the
    repository locks on a separate session-mode pool. See [Sizing](#sizing).
12. **Cold starts.** Scale to zero after 2 hours idle stays. A 10 to 30 s wake on the first request is accepted, and
    admins pin busy projects warm. Every ingress and proxy timeout must be longer than `wakeTimeout`. See
    [Project Git pods](#project-git-pods).
13. **EFS quota.** Stashyard enforces a soft quota per project on EFS, counting bytes per push; Azure shares keep
    their size as the hard limit. See [Storage](#storage-one-share-per-project).
14. **Single-repository restore.** Incremental bundle exports daily and a full one weekly, skipping unchanged
    repositories, so a single-repository restore loses at most one day; whole projects restore from storage
    snapshots (on EFS, from bundles). See [Backups](#backups).
15. **Volumes and rights.** Replacing the ClusterRole for static PersistentVolumes: each project's PVC is provisioned
    dynamically by an operator's StorageClass, as CloudBees CI's operations center gets volumes for its managed
    controllers. On Azure a `file.csi.azure.com` class per pre-created storage account (a share per PVC); on AWS an
    `efs.csi.aws.com` class in `efs-ap` mode per file system (an access point per PVC). The controller has no
    cluster-scoped rights and creates no PersistentVolumes. See [Storage](#storage-one-share-per-project).
16. **Code search.** Cross-repository code search is in version 1, on a Zoekt index in its own search pods, with the
    default branch and configurable extra branches of every repository indexed after each push, results filtered by
    read permission, and minimal load on PostgreSQL. See [Code search](#code-search).

### Projects, repositories and permissions

- **Projects.** A project has a key that matches `^[A-Z][A-Z0-9_]{0,127}$`, as Bitbucket's does, plus a name and a
  description.
- **Repositories.** A repository has a slug that matches `^[a-z0-9][a-z0-9._-]{0,127}$`, unique within its project.
  Its name is free text. Clone URLs are case-insensitive on the key, as in Bitbucket:
  - `https://<host>/scm/<key>/<slug>.git`
  - `ssh://git@<host>:7999/<key>/<slug>.git`
- **Permissions** are Bitbucket's levels, granted to users and groups:
  - project `PROJECT_READ`, `PROJECT_WRITE` and `PROJECT_ADMIN`;
  - repository `REPO_READ`, `REPO_WRITE` and `REPO_ADMIN`;
  - a global `PROJECT_CREATE`.

  A repository grant adds to its project's grant and never takes it away. Stashyard admins can do everything.
  Anonymous read is a per-project and per-repository flag, off by default. These are their own tables, not permission
  targets: permission targets match repository names and paths, while Bitbucket permissions are per object, and the
  importer and the REST API both need Bitbucket's shape.
- **Key scopes.** An API key's `repositories` scope accepts `git:<KEY>/<slug>` and `git:<KEY>/*` patterns, next to
  package repository names. `read_only` keys can fetch but never push, comment or approve.
- **Hidden equals missing**, as under `/artifactory`. A repository the caller cannot read answers like one that does
  not exist:
  - `404` over HTTPS (`401` with `WWW-Authenticate` for anonymous callers, so git asks for credentials);
  - "repository not found" over SSH.

### Storage: one share per project

Each **project** gets one volume: a **PersistentVolumeClaim** `stashyard-git-p<project-id>` in the release namespace,
ReadWriteMany, **dynamically provisioned** by a StorageClass of the Azure Files or the EFS CSI driver (decided,
[answer 15](#owner-decisions)). This is the model CloudBees CI uses for the controllers its operations center
manages: the operator owns the StorageClass, the application asks for a claim, and the cluster's provisioner makes
the volume. Stashyard creates no PersistentVolumes and no cloud resources, and has no cluster-scoped rights. Each
repository is a folder inside its project's volume, `<volume root>/repos/<repo-id>.git`, named by id so that renaming
a repository or its project never touches storage. One volume per project, rather than per repository, is the
owner's choice of 2026-12-16 (decision 1 as changed; see [Alternatives considered](#alternatives-considered)).

The volume root holds a `.stashyard-project` marker file with the project id; each repository folder holds a
`stashyard-repo` file with the repository id, which Git ignores in a bare repository. Every PVC is labelled
`stashyard.io/cluster=<id>` and `stashyard.io/project=<project-id>`.

**One model, two drivers.** Only isolating drivers are accepted (decided, [answer 2](#owner-decisions)); what each
driver makes per PVC differs:

| | Azure Files CSI (`file.csi.azure.com`) | EFS CSI (`efs.csi.aws.com`) |
| --- | --- | --- |
| Per-project object | A classic NFS file share of its own, in the storage account the StorageClass names (decided, [answer 10](#owner-decisions)) | An EFS access point of its own (its own directory and POSIX identity) on the file system the StorageClass names |
| Quota | The PVC's `requests.storage` is the share's provisioned size, a hard limit enforced by Azure; growing it is a PVC patch (`allowVolumeExpansion: true`) | None from EFS: the size in the PVC is not enforced. Stashyard's soft quota applies (below) |
| Bill | Per share, so per project | One EFS bill per file system. **Per-project cost is a Stashyard usage report** (each project's measured size and traffic), not a separate bill |
| Snapshots | Per share: a `VolumeSnapshot` of the project's PVC | None per project: AWS Backup covers the whole file system. **A whole-project restore on EFS uses the repositories' bundles** ([answer 14](#owner-decisions)) |
| Who provisions | The driver's controller, with its own Azure identity, in pre-created accounts | The driver's controller, with its own IAM role, on pre-created file systems |
| Limits that matter | Per storage account (table below) | 10,000 access points per file system by default, raisable ([quotas](https://docs.aws.amazon.com/efs/latest/ug/limits.html)); Elastic throughput and IOPS per file system; 25,000 connections per file system |

Every other provisioner is refused. The controller reads the provisioner that bound each project's PVC from the
PVC's own `volume.kubernetes.io/storage-provisioner` annotation, which needs no cluster-scoped right, and refuses to
start a project whose volume came from another driver, such as in-tree `nfs`, `nfs.csi.k8s.io` or
`nfs-subdir-external-provisioner`, which hand out subdirectories of one export with no isolation.

**The StorageClasses.** The Helm chart renders them from its values (`git.storage.azure.accounts` or
`git.storage.efs.fileSystems`), one class per storage account or file system, so each class's parameters are known
and checked when the chart is installed; an operator who brings their own classes lists them in
`git.storage.classes` and the chart checks them at install time with Helm's `lookup`. Stashyard itself never reads a
StorageClass (that would need a cluster-scoped `get`). Every class has `volumeBindingMode: Immediate`, so the
`git.provision` job sees a provisioning failure on the PVC instead of a pod stuck `Pending`, and a sleeping project
still has a bound volume to snapshot or resize; `allowVolumeExpansion: true`; and the mount options below.

- **Azure: one StorageClass per pre-created storage account.**

  ```yaml
  provisioner: file.csi.azure.com
  parameters:
    protocol: nfs
    storageAccount: <pre-created account>   # the account must already exist
    resourceGroup: <its resource group>
    skuName: PremiumV2_LRS                   # or PremiumV2_ZRS, Premium_LRS, Premium_ZRS, as the account is
    rootSquashType: NoRootSquash
    mountPermissions: "0770"
    fsGroupChangePolicy: OnRootMismatch
    provisionedIOPS: "3000"                  # provisioned v2 only (driver v1.33.4 or later)
    provisionedBandwidth: "100"
  mountOptions: [nfsvers=4.1, hard, lookupcache=positive, nconnect=4]
  ```

  With `storageAccount` set, the driver creates each PVC's share in that existing account and never creates one
  ([driver parameters](https://github.com/kubernetes-sigs/azurefile-csi-driver/blob/master/docs/driver-parameters.md)).
  The account's limits decide how many projects one class can hold, from Microsoft's
  [scale targets](https://learn.microsoft.com/en-us/azure/storage/files/storage-files-scale-targets) and
  [billing](https://learn.microsoft.com/en-us/azure/storage/files/understanding-billing) pages. NFS needs an SSD
  account, provisioned v2 or v1 (pay-as-you-go does not support NFS):

  | | SSD provisioned v2 (`PremiumV2_LRS`, `PremiumV2_ZRS`) | SSD provisioned v1 (`Premium_LRS`, `Premium_ZRS`) |
  | --- | --- | --- |
  | Classic shares per account | 50 | 1,024 (Microsoft recommends 50 or fewer) |
  | Account capacity, IOPS and throughput | 256 TiB, 102,400 IOPS, 10,340 MiB/s | 100 TiB, 102,400 IOPS, 10,340 MiB/s |
  | Share minimum | 32 GiB, 3,000 IOPS and 100 MiB/s, each provisioned separately | 100 GiB; IOPS and throughput follow from the size |
  | How performance scales | Set per share. Recommended IOPS `3000 + 1 × GiB`, throughput `100 + ceil(0.1 × GiB)` MiB/s; each may be set up to 5× its recommendation | Baseline IOPS `3000 + 1 × GiB` (burst to `max(3 × GiB, 10000)`), throughput `100 + ceil(0.04 × GiB) + ceil(0.06 × GiB)` MiB/s; at most 102,400 IOPS and 10,340 MiB/s |
  | Oversubscribing the account | Not possible: the shares' provisioned storage, IOPS and throughput cannot exceed the account's | Possible: usage above the account's limits is throttled |

  - **So 200 projects need several accounts, and so several classes.** On provisioned v2, an account's 102,400 IOPS
    hold at most 34 shares at the 3,000-IOPS minimum (34 × 3,000 = 102,000), fewer than its 50-share limit, so 200
    projects need at least 6 accounts, 7 with headroom, and more if shares are provisioned above the minimum. On
    provisioned v1, 200 shares of 100 GiB fit one account's share and capacity limits, but their baseline (200 ×
    3,100 = 620,000 IOPS) would oversubscribe its 102,400 IOPS six times over, against Microsoft's advice of at most
    50 shares, so the chart sets 50 projects per class: 4 accounts.
  - **Cost** ([answer 3](#owner-decisions)). Every share is provisioned and billed at its minimum whether it is used
    or not, once per project that has a repository. With provisioned v2, which Microsoft recommends for new
    deployments, 200 projects cost at least 6,400 GiB, 600,000 IOPS and 20,000 MiB/s provisioned; with provisioned
    v1, at least 20,000 GiB.
  - **Encryption in transit** is a property of the pre-created account here: the driver's `encryptInTransit`
    parameter applies only to accounts the driver creates itself. With it on, the driver mounts through its AZNFS
    helper.
- **AWS: one StorageClass per pre-created EFS file system**, normally one.

  ```yaml
  provisioner: efs.csi.aws.com
  parameters:
    provisioningMode: efs-ap
    fileSystemId: fs-0123456789abcdef0
    directoryPerms: "700"
    gidRangeStart: "100000"                  # one POSIX identity per access point, so per project
    gidRangeEnd: "199999"                    # 100,000 ids, more than the 10,000 access points
    basePath: /stashyard                     # where access-point directories go; not an isolation boundary
    subPathPattern: ${.PVC.namespace}/${.PVC.name}
    ensureUniqueDirectory: "true"            # the default; keeps two access points off one directory
    reuseAccessPoint: "false"                # the default; true would share an access point by PVC name
  mountOptions: [tls, nfsvers=4.1, hard, lookupcache=positive]
  ```

  Each PVC gets an access point whose root is its own directory under `basePath`, created with mode `700`
  ([driver parameters](https://github.com/kubernetes-sigs/aws-efs-csi-driver/blob/master/docs/parameters.md)). A
  project pod therefore sees only its own project's directory.
  - **A distinct identity per project, as defence in depth.** With `gidRangeStart` and `gidRangeEnd` set (and no
    fixed `uid` or `gid`), the driver gives each access point its own id from the range, and the access point
    enforces it: EFS "replaces the NFS client's user and group IDs with the identity configured on the access point
    for all file system operations", and new files are owned by it
    ([enforcing a user identity](https://docs.aws.amazon.com/efs/latest/ug/enforce-identity-access-points.html)). So
    even a mount that reached another project's directory would act as the wrong owner against a mode-`700` root.
    The project pods still run as uid 65532 with `fsGroup: 65532` (the Restricted standard requires a non-root uid); on EFS that
    uid never reaches the server, because the access point substitutes its own, and the files therefore show another
    owner inside the pod, which the `-c safe.directory` setting (below) already allows. The fixed `uid`/`gid` of
    65532 was the simpler choice and is rejected for this reason; the range must not include 0, which would need
    `ClientRootAccess`.
  - **How many projects per file system.** EFS allows 10,000 access points per file system by default (raisable
    through AWS Support), so the 200-project target fits in one file system 50 times over. Add a second file system,
    as a second StorageClass, when the first nears its access points, when its Elastic throughput or IOPS limits
    (250,000 read and 50,000 write IOPS by default; 60 GiB/s read and 5 GiB/s write in the largest Regions) or its
    25,000 connections become the bottleneck, or to split the backup scope, bill or blast radius for a group of
    projects.
  - **Cost.** One file system means one EFS bill. Per-project cost becomes **a Stashyard usage report**: each
    project's measured size (the sum of its repositories' sizes) and its traffic, from Stashyard's own metrics.
    Operators who need a separate AWS bill for some projects put them on another file system and StorageClass.
  - **Quota.** EFS has no size limit or quota at all, so **Stashyard's soft quota is the enforcement** (decided,
    [answer 13](#owner-decisions); below).
  - **Restore.** AWS Backup backs up the whole file system, not one project. A whole-project restore on EFS is done
    from the repositories' bundle exports ([answer 14](#owner-decisions)); an AWS Backup restore is for losing the
    whole file system.
  - **The file system is the operator's:** created encrypted, with a mount target in each Availability Zone the nodes
    run in, a security group allowing TCP 2049 only from the nodes, and a file system policy that:
    - denies every action on connections without TLS (`aws:SecureTransport` false);
    - **denies `elasticfilesystem:ClientMount` to every principal when `elasticfilesystem:AccessPointArn` is
      absent** (a `Null` condition on that key set to `"true"`), so every mount must go through an access point.
      The CSI node role can mount the whole file system, so without this an EFS volume mounted without an access
      point (an administrator's static PV, or an inline CSI volume in another namespace) could read every project,
      and running as any one uid is easy
      ([access points in IAM policies](https://docs.aws.amazon.com/efs/latest/ug/access-points-iam-policy.html));
    - grants `ClientMount` and `ClientWrite` only to the EFS CSI driver's node role, with no `ClientRootAccess`.

    Without a policy, EFS grants full access to any client that can reach a mount target
    ([IAM for NFS clients](https://docs.aws.amazon.com/efs/latest/ug/iam-access-control-nfs-efs.html)). The install
    docs give the policy. Mount targets no longer grow with projects: the 1,400 per VPC no longer bound
    the design.

**Only Stashyard may use its classes.** A StorageClass can be used from any namespace, so other workloads could
otherwise take an account's shares or a file system's access points. The chart therefore installs a second,
cluster-wide `ValidatingAdmissionPolicy` and binding that refuses the creation of a PersistentVolumeClaim naming one
of Stashyard's classes in any namespace but the release namespace, and it never marks those classes as the default
(the default class is filled in by a mutating admission step that runs before validation, so a claim with no class
would be checked too). The chart's installer applies it; Stashyard itself still has no cluster-scoped right. A
`ResourceQuota` with `<class>.storageclass.storage.k8s.io/persistentvolumeclaims: 0` would do the same, but it is
namespaced: it needs one quota in every other namespace, including namespaces created after the install, which
nothing would add. The install docs describe the policy.

**Placement.** A new project's PVC goes to the configured class with the most headroom: projects per class below its
`maxProjects` (34 for a provisioned v2 account, 50 for v1, 1,000 for an EFS file system by default), counted from
Stashyard's own PVCs. Counting can be wrong (a share created by hand in the account, a raised or lowered limit), so
**a failure to create the share or access point counts as "class full"**: when the PVC's events show the driver's
provisioning failure for lack of room (the account's share, capacity or IOPS limits, or the file system's access
points), the job deletes the PVC, marks the class full until an admin clears it or its count drops, and tries the
next class. A full set of classes refuses new projects with "no storage class has room; add a storage account (or
file system) and its class". A volume never moves between classes by itself.

**Install requirements for Git storage.** Kubernetes 1.30 or later; the Azure Files or EFS CSI driver, with its
identity granted as under Credentials (below); the pre-created storage accounts (with their network rules and
encryption in transit) or EFS file systems (with mount targets, security group and the policy above); and, for Azure
snapshots, the `snapshot.storage.k8s.io/v1` CRDs, the external snapshot controller and a `VolumeSnapshotClass` for
`file.csi.azure.com` (the chart renders the class when asked; the CRDs and the controller are the cluster's). The
chart installs the StorageClasses and both admission policies.

**Mount options.** The CSI driver mounts the volume on the node, so the options that [Git on NFS](#git-on-nfs) relies
on are in the StorageClass: `nfsvers=4.1`, `hard` and `lookupcache=positive` on both drivers, `nconnect=4` on Azure
only (EFS does not support `nconnect`), plus EFS's `tls`. Stashyard cannot read the StorageClass at run time, so each
project pod checks its own mount in `/proc/self/mountinfo` at start: the file system must be `nfs4`, `hard`, with
`lookupcache=pos` or `none`. A pod whose mount fails the check stays unready, and the project shows why.

**What a project gets from its volume.**

- **Its own quota and, on Azure, its own bill and snapshots** (above). A single-repository restore uses the
  repository's bundle and pull-request export (see [Backups](#backups)), never a snapshot.
- **Repositories do not block each other.** The PostgreSQL lock stays per repository (see
  [Git on NFS](#git-on-nfs)), so pushes to two repositories in one project run in parallel. Only quota is shared,
  and it is checked per project (below).

**When the volume is created.** A project's PVC is created when its **first repository** is created, not when the
project is created:

- Projects are often created empty, for permissions first or by the importer for a Bitbucket project with no
  repositories, and an empty project should cost nothing: on Azure every share is billed at its provisioned minimum
  from the moment it exists.
- Creating a project stays synchronous and cannot fail on storage, as in Bitbucket: `POST /rest/api/1.0/projects`
  answers `201` at once.
- The first repository of a project waits for its volume (seconds for an access point, about as long as a share
  creation on Azure). Later repositories in the project are created at once. An admin who wants no wait can
  provision a project's volume ahead (`POST /api/v1/git/projects/{key}/storage`, `PROJECT_ADMIN`).

**Quota is per project** (decided, [answer 13](#owner-decisions)). Every project has `quota_bytes`, and its usage is
the sum of its repositories' sizes.

- **Azure:** the share's provisioned size, the PVC's `requests.storage`, is the hard limit, enforced by Azure.
- **EFS:** Stashyard enforces a **soft quota**. It counts each push's bytes with the quota reservation rows below
  and refuses a push that would go over. Storage never refuses a write, so maintenance (a repack or garbage
  collection, which writes new packs before deleting old ones) may go over the quota briefly; it is not stopped.
- A repository's size is the sum of its pack and loose object sizes, read after every push and maintenance run
  (`git count-objects -v`) and stored on the repository row, so the portal shows each repository's share of the
  project's usage, and the usage report adds them up per project.
- The `pre-receive` step measures the received pack in the quarantine directory (`GIT_QUARANTINE_PATH`, where
  receive-pack has already written it). It then reserves that many bytes against the project in one short
  transaction: it locks the project row (`SELECT ... FROM git_projects WHERE id = $p FOR UPDATE`), sums the
  project's unexpired rows in `git_quota_reservations`, and inserts a row for this push (its push id, the pod's UID,
  the byte count, and an expiry of `git.maxPushDuration`, 1 hour) only if `used_bytes` plus the reservations plus
  the pack fit in `quota_bytes`. Otherwise the push is refused with a message naming the project quota, the
  project's usage and the pack size. The row lock is held for milliseconds, so pushes to different repositories of
  one project never wait for each other, and together they cannot pass the quota.
- The push deletes its reservation when it ends, whichever way, and updates `used_bytes` from the new size. **A
  crashed pod cannot leak quota:** the sum ignores expired reservations, the hourly storage reconcile deletes them,
  and stale-lock recovery (see [Git on NFS](#git-on-nfs)) deletes the reservations of a pod whose lock lease
  expired. Git deletes a refused push's quarantine, so nothing is kept.
- Maintenance needs headroom: a full or geometric repack writes the new pack before it deletes the old ones, and
  retired packs are kept for an hour (below), so one repository's usage can briefly reach about twice its size.
  Maintenance runs one repository at a time per project, and on Azure is skipped, with a warning, when the free space
  reported by the share (`statfs`) is below that repository's size; on EFS `statfs` reports no meaningful limit, so
  the repack runs. On Azure a provisioned size of at least the project's usage plus its largest repository is
  recommended, and the portal warns above 50 %.
- On Azure a write that hits the quota fails in Git with `ENOSPC`, and Stashyard reports "project storage is full"
  rather than Git's error. A repack that hits `ENOSPC` leaves the old packs in place and is retried after the volume
  is grown.

**Credentials.** Stashyard's own cloud identity needs **no rights for Git storage**: it calls no Azure or AWS API for
it. The CSI drivers provision with their own identities, which the operator grants as each driver documents: on AKS
the Azure Files driver's identity needs to create and delete shares in the listed accounts (the driver documents
Storage Account Contributor); on EKS the EFS driver's controller role needs `CreateAccessPoint`, `DeleteAccessPoint`,
`DescribeAccessPoints`, `DescribeFileSystems` and `TagResource` on the listed file systems, and its node role the
mount rights above.

**NFS has no user authentication.** Azure Files NFS shares authenticate no user: the storage account's network rules
(a private endpoint, or a service endpoint with virtual-network rules) are the only access control
([NFS shares](https://learn.microsoft.com/en-us/azure/storage/files/files-nfs-protocol)). Any host on an allowed
subnet can mount any share in the account and write as any uid. The install docs therefore require a dedicated node
pool subnet for the cluster, accounts reachable only from it, and on EFS the mount-target security group allowing
only the nodes plus the file system policy above. Inside the cluster, only project pods mount a project's PVC, the
admission policy keeps the controller from mounting anything else, and the NetworkPolicy keeps other pods from
reaching project pods.

**Provisioning lifecycle and failures.**

1. **Creating a repository** inserts it in `provisioning` state.
   - If its project's volume is `ready`, the repository is initialized at once, under its lock: `git init --bare` in
     `repos/<repo-id>.git` with the repository's configuration, then the marker file. The `POST` answers `201` with
     `"state": "ready"`.
   - Otherwise the same transaction enqueues a `git.provision` job for the project (one per project, however many
     repositories wait), and the `POST` answers `201` with `"state": "provisioning"`. The Bitbucket API answers the
     same, and clients that poll the repository see `AVAILABLE` once ready (Bitbucket's `INITIALISING`/`AVAILABLE`
     states). When the volume is ready, the job initializes every repository of the project that is waiting.
2. **The `git.provision` job** (ADR 0006: any pod, lease, retries) picks the class (placement, above), records it,
   and creates the PVC; the PVC's name is the idempotency key, so a retry finds the claim it made. It waits for the
   PVC to be `Bound`, checks the provisioner annotation, then creates the project's Deployment, Service and HPA and
   scales it to one replica. The first project pod checks its mount, prepares the volume root (below) and
   initializes the waiting repositories. The volume then becomes `ready`.

   **Ownership of the volume root.** No Stashyard process runs as root, so the volume must already be writable by
   uid 65532 when a project pod mounts it:
   - **EFS:** the access point creates its root directory with mode `700`, owned by the project's id from the class's
     range, and presents every request as that id, so the pod's own uid does not matter for writes.
   - **Azure:** shares keep `NoRootSquash`. The pod runs with `fsGroup: 65532`, and the class sets
     `fsGroupChangePolicy: OnRootMismatch` and `mountPermissions: "0770"`, so the driver, which mounts as root on the
     node, gives the root to group 65532 with group write.

   The first project pod then creates `repos/`, `trash/` and `incoming/` with mode `0750` and writes the
   `.stashyard-project` marker. A root that is neither empty nor marked with the expected project id is never
   changed, and provisioning fails.

   **`safe.directory`.** Git refuses to work in a repository whose owner differs from the current user unless it is
   listed in `safe.directory`. Stashyard runs Git with `GIT_CONFIG_NOSYSTEM=1` and `HOME=/nonexistent`, so neither a
   system nor a global config file exists to list it. So every invocation passes `-c safe.directory=<repository
   path>`. With the ownership above this is normally unneeded, but it keeps Git working on a volume whose owner is
   mapped differently (`AllSquash`, or an access point with its own gid).
3. **Failures.** The job reads the PVC's events (`ProvisioningFailed`, with the driver's message: an Azure account out
   of room or quota, a missing permission, an EFS access-point limit). A PVC not `Bound` within 10 minutes, or a
   provisioner refused as above, fails the job: the project's volume and its waiting repositories become `failed`,
   with the message, shown in the portal and the API. An admin can retry, which deletes the failed PVC and makes a
   new one, possibly in another class, or delete the waiting repositories.
4. **A `git.storage.reconcile` job** runs hourly on one pod. It lists the labelled PVCs in the release namespace and
   compares them with the database:
   - a PVC with no project row is purged (below) and deleted after 24 hours;
   - a project whose PVC is gone, or `Lost`, has its volume and repositories marked `failed`;
   - a repository folder with no row, or a row with no folder, is reported by the project's pod when it next runs;
   - with a `Retain` reclaim policy, the volumes of deleted PVCs are listed for an administrator (below);
   - all are reported as metrics (`stashyard_git_storage_orphans`, `stashyard_git_storage_missing`).

   It cannot see PersistentVolumes or cloud resources, and does not need to: every volume it owns has a PVC.
5. **Deleting a repository** moves it to `deleting` and renames its folder to `trash/<repo-id>-<time>.git` on the same
   volume, under its lock, which is instant. The folder is removed after the soft-delete grace period
   (`git.deleteGrace`, 7 days), during which an admin can restore the repository by renaming it back. **The volume is
   never deleted with a repository,** even the last one: an empty project keeps its volume, its quota and its
   snapshots until the project itself is deleted.
6. **Deleting a project** is allowed only when it has no live repositories, as in Bitbucket. Repositories still in
   their delete grace period are purged with it (their rows go; their folders stay in the retained volume). The
   project row is removed at once, so its key can be reused; its Deployment, Service and HPA are deleted at once,
   but its PVC is kept, marked `retained`, for `git.storage.projectRetention` (30 days), so an admin can still recover
   a repository from it (`stashyard admin git restore --retained <project-id>` starts a project pod on it) or from its
   snapshots. Then a job **purges** it: a short-lived project pod deletes everything under the volume root, because
   the EFS driver deletes an access point but not its directory unless its controller runs with
   `--delete-access-point-root-dir`. Then it deletes the PVC and the `git_shares` row. What happens to the volume is
   the StorageClass's **reclaim policy**:
   - **`Delete`, the chart's default.** The driver deletes the Azure share, or the EFS access point, at once. Stashyard's
     own 30-day retention, its snapshots and the bundle exports are the safety net.
   - **`Retain`,** for operators who want a volume to survive anything that deletes its PVC, including the deletion of
     the namespace. Released volumes are then never deleted automatically: Stashyard cannot see or delete
     PersistentVolumes, so it records each PVC's bound volume name in `git_shares` and lists the released ones
     (`stashyard admin git storage released`) for a cluster administrator to delete.

   A new project with the same key gets a new id, and so a new PVC.
7. **Moving a repository to another project** (`PUT {R}` with a different `project.key`, as in Bitbucket, or the
   portal; `REPO_ADMIN` on the repository and `PROJECT_ADMIN` on the target) copies the repository between volumes.
   Each project pod mounts only its own volume, its git has no network transport (`NO_CURL`,
   `protocol.allow=never`), and the NetworkPolicy lets project pods talk only to main pods. So the copy is made of
   bundles that a main pod streams from one project pod to the other. It is a `git.move` job, run by a main pod,
   which wakes both projects:
   1. The target project's volume is provisioned if needed, and the target quota is checked for the repository's
      size.
   2. **A first copy, without the lock.** The main pod asks the source project pod for `git bundle create - --all`
      (every ref, including `refs/pull-requests/*` and `refs/stashyard/*`) and streams it, unbuffered, to the
      target project pod. The target writes it to `incoming/<repo-id>.bundle`, creates `incoming/<repo-id>.git` with
      `git init --bare`, runs `git bundle verify` and `git bundle unbundle` (which indexes the pack), and sets the
      refs the bundle lists with `git update-ref --stdin`. Neither project pod connects to the other, and no Git
      transport is used. Most of the data is copied while pushes continue.
   3. **A final incremental bundle, under the lock.** The job takes the repository lock; pushes and merges wait or
      are refused with "repository is being moved". The source creates `git bundle create - --all --not <tips of
      the first copy>`, which holds only what changed (nothing, if the refs are equal), and the target applies it
      the same way. The target then sets its refs to exactly the source's list, deleting refs the source deleted,
      writes the repository's Stashyard configuration, and checks that its refs equal the source's and that
      `git fsck --connectivity-only` passes.
   4. It renames `incoming/<repo-id>.git` to `repos/<repo-id>.git`, deletes the bundles, and in one transaction,
      still holding the lock, updates the repository's `project_id` and both projects' `used_bytes`. Reads switch to
      the new volume with the next request.
   5. It releases the lock, and moves the old folder to the source volume's `trash/`, removed after
      `git.deleteGrace`.

   The repository's id, pull requests, permissions and history stay as they are; only its clone URL changes, as in
   Bitbucket. If the job fails before step 4, the copy is removed and nothing has changed.

### Project Git pods

The Git server runs only on Kubernetes (decided, [answer 4](#owner-decisions)). There is no mount helper, no
DaemonSet, no hostPath and no privileged container. Each project's data is served by **project Git pods** that mount
only that project's PVC, through the cluster's CSI driver, as any pod mounts a volume.

**What the main deployment does.** The existing Stashyard Deployment (the "main" pods: portal, `/api/v1`, artifact
repositories, `/rest/`, `/mcp`, SSH) also acts as the controller for Git. One main pod at a time leads the
controller, under a PostgreSQL advisory lock with fencing, as other singleton jobs do (ADR 0006). Per project it
creates, in the release namespace, all labelled `stashyard.io/cluster=<id>` and `stashyard.io/project=<project-id>`:

- the **PVC** `stashyard-git-p<project-id>` (above), which the StorageClass's CSI driver provisions;
- a **Deployment** `stashyard-git-p<project-id>` of project Git pods, which mount that PVC at
  `/var/lib/stashyard/git/project` and nothing else from storage;
- a **Service** of the same name (`ClusterIP`, port 8080), through which main pods reach them;
- a **HorizontalPodAutoscaler** for the Deployment (below).

The main pods' ServiceAccount gets a namespaced Role and nothing privileged: `persistentvolumeclaims`, `deployments`,
`services` and `horizontalpodautoscalers` create, get, list, watch, patch and delete; `pods`, `endpointslices` and
`events` get, list and watch; `volumesnapshots` create, get, list and delete. It cannot create pods directly. **It
has no cluster-scoped rights at all** (decided, [answer 15](#owner-decisions)): no ClusterRole, no PersistentVolumes,
no StorageClasses. Volumes come only from the StorageClasses the operator installed.

**An admission policy limits what the controller can create.** A namespaced Role still lets a compromised main pod
create a Deployment that mounts something else, or a PVC that names a pre-existing PersistentVolume (`spec.volumeName`)
such as an administrator's `hostPath` volume, and the Restricted Pod Security Standard does not look at volumes'
backends. So the Helm chart ships a `ValidatingAdmissionPolicy` and its binding (`admissionregistration.k8s.io/v1`,
stable since Kubernetes 1.30;
[ValidatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)).
They apply only to requests from the main pods' ServiceAccount (a `matchConditions` expression on
`request.userInfo.username`), take the release's values from a parameter ConfigMap, match `CREATE` and `UPDATE` of
PersistentVolumeClaims and Deployments in the release namespace, and refuse, with CEL rules:

- a PersistentVolumeClaim not named `stashyard-git-p<id>`, whose `storageClassName` is not in the release's
  allowlist (the classes in `git.storage`), whose access mode is not `ReadWriteMany`, or whose `spec.volumeName` is
  set: every project volume is provisioned dynamically, so no claim may name an existing volume;
- a Deployment whose pod template uses an image other than the release image (by digest), a ServiceAccount other
  than the project pods' own, `automountServiceAccountToken` other than `false`, a volume other than its own
  project's PVC and an `emptyDir` (no `hostPath`, no inline CSI or NFS volume), a host namespace or port, a security
  context outside the Restricted standard, or a command other than `stashyard git-project`.

The policy is the reason the Git server needs **Kubernetes 1.30 or later**, checked at startup. The project pods'
ServiceAccount has no Role at all, and its token is not mounted.

**Network policy.** A NetworkPolicy lets only main pods reach project pods, on the internal port. Project pods may
reach only the chart's PgBouncer (see [Sizing](#sizing)), the main pods' internal port, and the cluster DNS (UDP and
TCP 53 to `kube-dns`), which they need to resolve PgBouncer's Service. Project pods never fetch from or push to
another Git server, and only PgBouncer and main pods reach PostgreSQL. Volume traffic is the CSI driver's, on the node, and is not subject to NetworkPolicy.

**What a project Git pod is.** The same image as the main pods (see [How Git is run](#how-git-is-run)), started as
`stashyard git-project --project <project-id>`, as uid 65532 with a read-only root file system and no capabilities,
so it passes the Restricted Pod Security Standard. It runs everything that touches repository files: smart HTTP and
SSH Git sessions, the hooks and the repository lock, server-side merges and diffs, file and commit reads for the
REST API and MCP, maintenance, moves and bundle exports for its project. It serves only its own project's
repositories, and only on its internal port. It has its own small database pools (below). Metadata that needs no
files (projects, permissions, pull-request lists and comments, settings) is served by main pods from PostgreSQL, so
browsing the portal does not wake a project.

**Routing.**

1. A request arrives at a main pod: HTTPS `/scm/<key>/<slug>.git/...`, an SSH session (the SSH listener is on the main
   pods, so host keys and authentication stay in one place), a `/rest/` call that reads or writes repository content,
   or an MCP Git tool.
2. The main pod authenticates the caller and checks the permission, as for any request. It resolves the project key
   and slug from a cache of project keys (200 entries) and repository slugs (up to 60,000), kept current by
   `NOTIFY`, so routing does not query the database in the steady state.
3. It forwards the request to `stashyard-git-p<project-id>:8080` with a short-lived internal token: the principal, the
   repository id, the operation and an expiry of 60 s, signed with a key shared by the release (sealed in the
   database). Project pods accept nothing else. SSH sessions are carried as a full-duplex HTTP/2 stream (stdin,
   stdout, stderr and the exit status); HTTPS bodies are streamed, never buffered whole.
4. The project pod checks the token, runs Git, and streams the answer back. Pushes still run the hooks in the project
   pod, which check branch protection, rules and quota against PostgreSQL themselves.

**Waking a sleeping project.** A project at zero replicas has no ready endpoint. The main pod that receives a request
for it:

1. sets the project's `wake_requested_at` and asks the controller, through `NOTIFY`, to scale the Deployment to
   `max(1, min_replicas)`; concurrent requests on any main pod join the same wake;
2. holds the request while the pod starts, sending SSH keepalives and nothing on HTTPS, up to
   `git.project.wakeTimeout` (50 s);
3. forwards it as soon as an endpoint is ready, or answers `503 Service Unavailable` with `Retry-After: 15` (SSH:
   "project is starting, try again") when the timeout passes.

A cold start is scheduling, the CSI mount and the process start, which this record expects at 10 to 30 s and phase
2 measures. Git clients wait that long without help: Git's HTTP client has no default total timeout, and SSH sessions
are kept alive. The proxies in front may not: ingress controllers and cloud load balancers commonly close a request
that sends nothing for 60 s (ingress-nginx's `proxy-read-timeout`, the AWS Application Load Balancer's idle
timeout). So `wakeTimeout` defaults to 50 s, below that, and the Helm chart's Ingress sets read timeouts of 300 s on
`/scm`, `/rest` and `/mcp` for ingress-nginx; the install docs ask for at least 120 s on any other ingress or load
balancer. **The rule is that every ingress and proxy timeout on the path must be longer than `wakeTimeout`**, so the
client always gets Stashyard's own answer (the forwarded request, or the `503` with `Retry-After`), never a proxy's
timeout. Startup validation warns when the chart's Ingress timeouts are not above `wakeTimeout`, and an operator who
raises the proxies' timeouts can raise `wakeTimeout` to match.

**Waking is rate-limited.** The controller starts at most `git.project.maxStarting` (10) project pods at a time.
Wakes for waiting requests go first. `prewarm` wakes are spread over 15 minutes behind them, and upgrades roll awake
projects in batches (below). So neither a prewarm nor an upgrade asks the scheduler, the CSI drivers and PostgreSQL to
start 200 pods at once.

**Scaling.**

- **To zero.** A project with no routed request for `git.project.idleTimeout` (2 h by default, configurable per
  project) is scaled to zero by the controller. Main pods record a project's last request in
  `git_projects.last_active_at`, at most once a minute per project and node. Jobs that need files (maintenance,
  snapshots, exports, moves) wake the project like a request and count as activity.
- **Pinned warm.** An admin can set `min_replicas` per project (`PROJECT_ADMIN` in the portal or the API), so busy
  projects never sleep. `git.project.prewarm` (a cron expression, empty by default) wakes every project that was
  active in the last 7 days, for example before working hours.
- **Up and down under load.** While a project runs, a HorizontalPodAutoscaler scales its Deployment between
  `max(1, min_replicas)` and `git.project.maxReplicas` (4) on CPU, measured against a realistic request: project
  pods request 250m CPU, and the HPA's target is 400 % of that, about one busy CPU per pod on average, with a
  3-minute scale-up stabilization window and a 5-minute scale-down window. One clone runs one `pack-objects` at about
  one CPU, so it does not scale a project out; sustained concurrent fetches do. Scaling to and
  from zero is the controller's: when it sets the Deployment to zero replicas, the HPA stops adjusting it (its
  `ScalingActive` condition becomes false) until the controller scales it up again, as Kubernetes documents for a
  target set to zero ([HPA](https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/)). This needs
  no custom metrics and no `HPAScaleToZero`.
- **Replicas share one PVC.** The PVC is ReadWriteMany, so a project's replicas, on any nodes, serve the same files.
  The per-repository PostgreSQL lock serializes writes across them as across main pods before.
- **Requests per pod.** Project pods request 250m CPU and 512 MiB by default (`git.project.resources`), with limits
  set by the operator (2 CPUs and 2 GiB recommended, so a pod can burst well above its request). `git.maxConcurrentPacks`
  applies per pod.

**Upgrades.** The controller writes every project Deployment's pod template from its own image reference and version.
After a Helm upgrade rolls the main pods, the new controller leader patches the project Deployments: sleeping projects
at once, since they start nothing, and awake projects in batches of `git.project.rolloutBatch` (10), waiting for each
batch to become available. Each Deployment rolls with `maxUnavailable: 0` and `maxSurge: 1`. During the roll, main
pods of the new version forward only to project pods that report a compatible internal API version (a header on every
answer), and project pods of the old version keep serving until replaced. Database migrations follow the existing
expand-then-contract rule, so both versions work against the same schema.

**Draining.** Git streams can be long: a large clone or push takes minutes.

- A project pod being stopped runs a `preStop` step that first turns its readiness off, waits 10 s for main pods to
  see the endpoint go, then stops accepting sessions and waits for its running Git processes to end. Its
  `terminationGracePeriodSeconds` is `git.project.drainTimeout` (600 s); whatever still runs then is killed, and the
  client retries.
- Main pods do the same for the streams they carry: the SSH listener and the Git proxy stop taking new sessions, and
  running ones continue, within a grace period of the same length on the main Deployment.
- **This is a cost of the two hops.** A stream is cut if either its main pod or its project pod is replaced, so an
  upgrade drains twice, once per tier, and a rolling upgrade of the main pods can take up to the drain time for each
  pod it replaces. Scaling down, by the HPA or the idle timeout, drains the same way.

**Garbage collection.** The controller reconciles on every change it sees (informers on its labelled Deployments,
Services, HPAs and PVCs) and fully every 10 minutes:

- a Deployment, Service or HPA labelled with this cluster whose project has no volume row, or whose volume is
  `retained` or being deleted, is deleted at once;
- a PVC whose project is gone is handled by the storage reconcile job (above): purged and deleted
  after 24 hours, or after `git.storage.projectRetention` for a deleted project;
- a project whose volume is `ready` but which has no Deployment gets one.

Orphans are reported as `stashyard_git_orphans{kind}`.

**Failure modes.**

- **A volume fails to mount.** The pod stays `ContainerCreating`, with the CSI driver's event. Waiting requests get
  the wake timeout's `503`. The controller reports the event's reason on the project's status, and an alert rule in
  the Helm chart fires when a project cannot start for 10 minutes.
- **A mount hangs** (a `hard` mount to a server that stopped answering). Processes touching it block in the kernel,
  and no timeout frees them.
  - Before a request starts a Git process for a repository, the project pod checks the repository's marker file with
    a `stat`, on a separate goroutine with a 5-second deadline. The readiness probe does the same for the project's
    marker.
  - At most one such probe is in flight per pod. Concurrent requests wait for its result rather than starting their
    own. A blocked `stat` holds an OS thread, and Go stops the process at 10,000 threads by default
    (`debug.SetMaxThreads`).
  - If the probe fails or times out, the pod turns unready for at least 60 seconds, main pods stop routing to it,
    and requests fail fast with `503` instead of piling up.
  - Git processes already blocked stay blocked until the server answers. The concurrency limit bounds how many there
    can be. A pod stuck this way may not terminate until the mount recovers, which is a property of `hard` NFS
    mounts.
- **The CSI driver restarts.** Encryption in transit runs inside the CSI driver: `efs-utils` in the EFS CSI node pods,
  and the AZNFS helper in the Azure Files CSI node pods when encryption in transit is on. A driver restart or upgrade
  that kills those tunnels stalls the mounts on that node until they are back. That is the driver's concern, not
  Stashyard's; the install docs ask operators to upgrade CSI drivers one node at a time, and phase 4 kills a driver
  node pod while clones run.
- **A project pod dies during a push.** Its database session ends and the repository lock is freed; its Git children
  die with it (below). The next lock holder recovers stale lockfiles.
- **Only Kubernetes.** VM and Docker installs keep artifact repositories, and `git.enabled` is refused at startup
  there with "the Git server needs Kubernetes".

### Sizing

The design is sized for the owner's target ([answer 5](#owner-decisions)): **up to 200 projects with hundreds of
repositories each, 20,000 to 60,000 repositories**, with headroom to twice that.

- **Storage objects.** 200 project PVCs, each with the volume its driver provisions.
  - Azure: 200 classic shares in at least 7 provisioned v2 accounts and classes (34 minimum-size shares fit one
    account's IOPS), or 4 provisioned v1 accounts at 50 shares each, of the 250 accounts per subscription and region.
    At the v2 minimum that is at least 6,400 GiB, 600,000 IOPS and 20,000 MiB/s provisioned before any data.
  - EFS: 200 access points on one file system, of its 10,000 by default. Mount targets stay one per zone for the
    file system, whatever the number of projects.
- **Pods.** At most 200 project Deployments. If every project were awake with one replica, 200 small pods; with the
  2-hour idle time, the expected number at any moment is the projects used in the last two hours. A cluster sized for
  the target should hold 200 project pods at their requests (50 CPU and 100 GiB at the defaults), plus the HPA's
  extra replicas for the busiest projects.
- **Cold starts.** A project used during a working day wakes once in the morning and stays warm until two hours after
  its last use, so the expected rate is about one cold start per active project per day, at most about 200 a day,
  each costing its first caller 10 to 30 s. CI systems that fetch overnight keep their projects warm or wake them
  once. `git.project.prewarm` and `min_replicas` remove even those for projects that need it.
- **PostgreSQL connections** (decided, [answer 11](#owner-decisions)) are counted per project **pod**, not per
  project. Main pods connect directly, as today. Project pods connect only through **PgBouncer, which the Helm chart
  ships** (a Deployment of 2 replicas behind a Service) with two databases:
  - **`stashyard`, in transaction mode**, for the request pool: `git.project.db.maxConns` (4) client connections per
    project pod. Each PgBouncer replica keeps `default_pool_size` (20) server connections for it, so 40 in all, and
    clients beyond that queue for a transaction, not for a connection.
  - **`stashyard_locks`, in session mode**, for the repository locks: `git.project.lockPool.maxConns` (2) client
    connections per pod, closed after 10 s idle. A session-level advisory lock lives on the server connection of the
    client that took it, which session mode keeps for the client connection's whole life; PgBouncer's
    `server_reset_query` (`DISCARD ALL`, which releases advisory locks) runs only when that client disconnects. Each
    replica allows `max_db_connections` (60) server connections for it, so at most 120 locked writes (pushes in their
    hook phase, merges, maintenance, of which maintenance at most 20) run at once across the cluster, and more wait within `git.lockTimeout`. If a
    PgBouncer replica restarts, the locks taken through it are released at once, as on a database failover, and
    fencing ([High availability](../ha.md)) covers that.
  - **The numbers at the target.** Project pods: 200 projects at one replica, 800 at `maxReplicas` (4) if every
    project were busy at once. PgBouncer clients: 200 × (4 + 2) = 1,200 normally, 800 × 6 = 4,800 at most, within
    the chart's `max_client_conn` (5,000 per replica). PostgreSQL server connections: main pods × (pool + lock pool +
    listener), for example 3 × (20 + 10 + 1) = 93, plus 40 for the transaction pool and 120 for the lock pool, about
    250 in all, whatever the number of project pods. The sizing guide asks for `max_connections` of at least 300
    (400 recommended), and startup validation computes the sum from the configuration and warns when it does not
    fit. Without PgBouncer the same pods would need up to 800 × 6 = 4,800 server connections.
  - `git.project.maxAwake` defaults to **200**, the target, so every project can be awake at once; beyond it, the
    least recently used unpinned project is put to sleep first.
  - **What transaction mode rules out**, so the project pods' request code never uses it: session-level advisory
    locks (`pg_advisory_lock`; transaction-level `pg_advisory_xact_lock` works), `SET` without `LOCAL` (timeouts are
    set with `SET LOCAL` inside the transaction), `LISTEN` (project pods have no listener; `NOTIFY` inside a
    transaction is delivered at commit and works), and server-side prepared statements unless PgBouncer is 1.21 or
    later with `max_prepared_statements` above zero. The chart's PgBouncer is 1.21 or later with
    `max_prepared_statements: 200`, but the request pool still sets pgx's **`QueryExecModeExec`** (the extended
    protocol with the unnamed statement and parameter types taken from the Go types, one round trip, no named
    statements), so it also works through an external pooler without that setting. The session-mode lock pool keeps
    pgx's default, `QueryExecModeCacheStatement`.
- **Routing.** Main pods keep project keys (200) and repository slugs (60,000, a few MB) in memory, refreshed by
  `NOTIFY`, so a Git request needs no extra query to find its project pod.
- **Code search** ([Code search](#code-search)). One search set of 3 pods by default, each with a block-volume PVC
  sized from `3.5 × indexed text / pods` plus 20 % (about 400 GiB each for the example of 1 TiB of shards), 2 CPUs
  and enough memory for the hot part of its shards in the page cache (8 GiB requested, 16 GiB recommended). Indexing
  load follows pushes: at most `git.search.workers` per pod, each one shallow fetch through a main pod. PostgreSQL
  sees one `git_search_index` row per repository and set (60,000), one update per push that moves an indexed
  branch, and one readable-set query per user per 30 s of searching.
- **Controller.** One reconcile loop, with informers on at most 800 labelled objects (200 each of PVCs,
  Deployments, Services and HPAs), a full resync every 10 minutes, and a work queue that handles one project at a
  time per worker (4 workers), with pod starts limited by `maxStarting` and rollouts by `rolloutBatch`. Desired state comes from `git_shares` and `git_projects`, 200 rows.
- **Database tables.** `git_repositories` holds up to 60,000 rows, `git_permissions` some hundreds of thousands, and
  the pull-request tables tens of millions of rows over the years (comments and activities). Every hot query is by
  repository or pull request and indexed for it: `git_repositories (project_id, slug)` unique, `pull_requests
  (repository_id, state, updated_at DESC)`, `pull_request_comments (pull_request_id, created_at)`,
  `pull_request_activities (pull_request_id, at)`, `git_ref_changes (repository_id, at DESC)`, and `git_permissions`
  by principal. `git_ref_changes` and `pull_request_activities` are partitioned by month on `at` (primary key
  `(id, at)`), so retention drops partitions instead of deleting rows. Phase 2 loads 60,000 repositories
  and 10 million pull-request rows into the test database and checks the plans of the listed queries.

### Git on NFS

**Git's own safety on NFS.**

- Git writes objects and packs to temporary files and renames them into place. It takes ref locks and other locks by
  creating `<name>.lock` with `O_CREAT|O_EXCL`, which NFSv4 implements atomically at the server, and commits them with
  `rename`, which is also atomic at the server.
- Close-to-open consistency means that a file renamed into place and opened afterwards on another node shows its full
  content.
- The weak spots are client caches: a negative directory-entry cache can hide a new loose object or ref from another
  node for up to the attribute-cache timeout. `lookupcache=positive` turns off negative lookup caching, at some cost
  in `LOOKUP` calls; it is in every StorageClass's mount options, and each project pod refuses a mount without it (see
  [Storage](#storage-one-share-per-project)). Bitbucket Data Center recommends `lookupcache=pos` for its NFS shared home
  ([cluster setup](https://confluence.atlassian.com/bitbucketserver/set-up-a-bitbucket-data-center-cluster-996641208.html)),
  and GitLab's NFS page says negative cache results cause problems with Git
  ([NFS](https://docs.gitlab.com/administration/nfs/)).

**Repository configuration**, written at `git init` and enforced at every start:

- `core.fsync=objects,reference,derived-metadata`, `core.fsyncMethod=fsync`. Git's default fsyncs only packs, and
  references are not fsynced unless `reference` is listed. These settings exist since Git 2.36
  ([git-config](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corefsync)). `batch` is not used:
  Git documents it as safe only on some local file systems, not NFS.
- `receive.fsckObjects=true`, `transfer.unpackLimit=1` (every push is kept as a pack, never exploded into many small
  NFS files), `core.logAllRefUpdates=true`, `gc.auto=0` (maintenance is scheduled, below) and
  `repack.writeBitmaps=true`.
- `receive.denyDeletes` and `receive.denyNonFastForwards` are not set: branch protection is decided in the hooks, per
  branch.
- The ref backend stays `files`. Reftable (Git 2.45) would make updates to many refs atomic and cheaper, but it is
  newer on NFS. `git refs migrate` can switch later (see [Open questions](#open-questions)).

**The repository's own config file is never trusted.** Anyone who can write to a share (an operator, a restored
snapshot, another host on the subnet) can edit `<repo>/config`, and several Git settings run programs. So every Git
invocation passes the security-relevant settings on the command line (`-c`), which overrides the file:

- `core.hooksPath=<Stashyard's hooks directory>`;
- `core.fsmonitor=false`, `core.sshCommand=` and `core.pager=cat`;
- `uploadpack.packObjectsHook=` (Git honours this one only from protected config, but it is set anyway);
- `uploadpack.allowAnySHA1InWant=false` and `uploadpack.allowFilter=true`;
- `receive.procReceiveRefs=`, `credential.helper=`, `protocol.allow=never` and `protocol.file.allow=never`;
- `safe.directory=<path>`;
- `uploadpack.hideRefs=refs/stashyard`, `receive.hideRefs=refs/stashyard` and `receive.hideRefs=refs/pull-requests`
  (below).

The `fsync`, `gc.auto` and `transfer` settings above are passed the same way.

- **The list is kept in one place** (`gitexec.SafeConfig`). A test asserts that a repository whose `config` sets
  `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `uploadpack.packObjectsHook`, `core.alternateRefsCommand`,
  `diff.external` and a `filter.<driver>` runs none of them.
- **Commands that could run a driver get extra flags.** Stashyard never runs diff or merge drivers, textconv or
  filters: diffs and merges pass `--no-ext-diff` and `--no-textconv`.
- **`.gitattributes` from repository content is ignored** for these. Phase 2b checks each Git command Stashyard runs
  against this list.

`GIT_CONFIG_PARAMETERS` would work too, but `-c` is visible in the process list and the audit of each invocation.

**Reserved refs.**

- `refs/pull-requests/*` is written only by Stashyard: the PR's source head. `refs/stashyard/*` is internal, holding
  trial merges.
- The `reference-transaction` hook, in its `prepared` state, refuses any client update to either namespace, whether
  pushed over HTTPS or SSH or sent through the API.
- `receive.hideRefs` hides both from pushes, so clients cannot see or update them. `uploadpack.hideRefs` hides
  `refs/stashyard`, so fetches cannot see it, while `refs/pull-requests/<n>/from` stays fetchable for CI.

**Tag protection.**

- Tags cannot be moved (force-updated) by anyone, including admins over git. A tag is changed only by deleting and
  recreating it, which needs `REPO_ADMIN` and is audited.
- Deleting a tag needs `REPO_ADMIN`, or a branch-permission-style restriction exemption on `refs/tags/<pattern>`.
- Creating tags needs `REPO_WRITE`.
- `rules.yaml` can add `tags: [{match: "v*", protect: {delete: false}}]` entries to forbid even admin deletion of
  release tags. Such an admin deletion then needs `rules.yaml` to change first.

**The per-repository PostgreSQL lock.**

- **The lock.** A session-level advisory lock on a dedicated connection, keyed by `hashtextextended('git:' ||
  repo_id, 0)`. It is taken only on a writable server, with fencing, as described in [High availability](../ha.md).
  Pushes, merges, ref updates through the API, branch and tag deletion, and maintenance take it. Fetches, clones,
  diffs and reads never do.
- **A separate connection pool for locks.** Each held lock occupies one database connection for as long as it is
  held, so these connections come from their own pool in each project pod, `git.project.lockPool.maxConns` (default
  2 per pod), through PgBouncer's session-mode database (see [Sizing](#sizing)), not the request pool.
  - A push needs a lock connection only during its hook phase, not while its pack uploads, so 500 SSH sessions do not
    need 500 connections.
  - When the pool is exhausted, a push waits for a connection within the same `git.lockTimeout`, then is refused as
    busy.
  - Startup validation checks the total against the server's `max_connections`, as described under
    [Sizing](#sizing), and warns when it does not fit.
- **Pushes** take it at the start of the hook phase, not for the whole push:
  1. `git receive-pack` receives the pack into its quarantine directory (`GIT_QUARANTINE_PATH`) without the lock.
     A slow upload never blocks others.
  2. Git then runs the `pre-receive` hook before it migrates the objects.
  3. The hook is the Stashyard binary itself. It calls back to its parent, the project pod's Stashyard process, over
     a Unix socket in the pod, with a per-invocation token passed in the environment.
  4. The parent takes the repository lock (waiting at most `git.lockTimeout`, 30 s; otherwise the push is refused
     with "repository busy, try again"), checks permissions, branch protection and quota, and answers.
  5. The `reference-transaction` hook (Git 2.28) runs in its `prepared` state with the lock held. It checks again
     with the final list of ref updates, and can still abort.
  6. In its `committed` state it records the ref changes in PostgreSQL (`git_ref_changes`), together with the
     webhook outbox rows and the audit entry, in one transaction.
  7. The lock is released when `receive-pack` exits.
  8. **receive-pack cannot outlive Stashyard.** If the Stashyard process crashes, its database session ends and the
     lock is freed. A `receive-pack` left running could then update refs with no lock held.
     - **The guarantee is the pod's PID namespace.** Stashyard is PID 1 in the project pod's container, and the pod
       does not share its process namespace. When PID 1 exits, the kernel kills every other process in the
       namespace, so no Git child survives a crash of Stashyard, and a stopped pod's processes die with its
       container.
     - `SysProcAttr.Pdeathsig = SIGKILL` is set too, as a second line only. Linux ties it to the OS thread that
       started the child, not to the process ([golang/go#27505](https://github.com/golang/go/issues/27505)), so Git
       children are started by one long-lived goroutine locked to its thread with `runtime.LockOSThread`, which never
       exits while the process runs. Each child also gets its own process group (`Setpgid`), so a request's timeout
       kills the whole group.
     - The hook's callback fails once the parent is gone, so a push in its hook phase is refused.
  9. **Losing the lock connection is fail-stop.** The lock can also be lost while Stashyard lives: a PgBouncer
     replica restarts, the session pool drops the connection, or the network fails. The advisory lock is then free
     for another pod, but the old holder's `receive-pack` or `update-ref` may still be running. So the holder renews
     a **lock lease** (below) on the lock connection itself every 5 s, with a 5 s deadline. If a renewal fails or
     does not answer, the holder kills the process groups of every Git process it runs for that repository with
     `SIGKILL` and fails the operation, **within 10 s of its last successful renewal**. Linux's NFS client waits
     killably, so `SIGKILL` ends a process blocked on a `hard` mount.
- **Merges and API ref updates** run under the lock from start to end. They run `git update-ref` with the expected
  old value, so Git itself refuses a stale update.
- **Git's lockfiles remain the last line of defence.** If a pod lost its lock (its database session ended) while
  Git was updating refs, and another pod took the lock before the first pod's Git process was killed, the second
  writer fails on `<ref>.lock` or on the old-value check; lockfiles are never removed while the first holder's lease
  runs. It cannot overwrite the first writer's work. The PostgreSQL lock adds what lockfiles cannot:
  - checks evaluated against a stable state;
  - one writer across many refs;
  - maintenance excluded while a push runs.
- **Lock leases.** Every locked operation writes a row in `git_lock_leases` when it takes the lock: the repository,
  the holder pod's name and UID, the operation, and `expires_at = now() + 30 s` by the database clock. It renews the
  row every 5 s on the lock connection (so renewals stop the moment that connection is lost). When the operation ends
  cleanly it deletes the row **before** it releases the advisory lock, so the next holder finds no lease and does not
  wait up to 30 s for nothing. A row left behind means a holder stopped mid-operation.
  - **The numbers:** renew every 5 s; kill the Git process groups within 10 s of the last successful renewal (above);
    lease 30 s from the last successful renewal. A lease therefore expires at least 20 s after its holder's Git
    processes were killed, or after its pod died, whichever ended them.
  - Database time is used throughout, so clock skew between pods does not matter.
- **Stale lockfiles.** A holder stopped mid-operation can leave a `.lock` file behind, and every later push fails on
  it. A new lock holder that finds another holder's lease row **waits until that lease has expired** (at most 30 s;
  if that is longer than the caller's remaining `git.lockTimeout`, the request is refused as busy and retried). Only
  then does it remove **every** `*.lock` file under `refs/`, plus `packed-refs.lock`, `config.lock` and
  `shallow.lock`, delete the old row and the quota reservations of that pod UID, and take its own lease.
  - Removing a lockfile that a live Git process holds would break Git's compare-and-swap on that ref. Waiting for
    expiry guarantees the process is dead: its holder killed it 20 s earlier, or its pod and with it the process
    namespace are gone.
  - It does not compare file modification times: NFS timestamps come from the server and the writing client, and
    clock skew between nodes would make an age test unreliable.
  - The removed files are logged.
- **Drift.** If the database transaction in the `committed` state fails after Git has already moved the refs, the
  ref changes stay in Git, which is the truth for refs. `git.refs.reconcile` (after every locked operation that failed
  to record, and hourly) compares the repository's refs with the last recorded state. It writes the missing
  `git_ref_changes` rows and events, marked `"reconciled": true`.

**Maintenance.**

- `git.maintenance` jobs run per repository, **only on repositories pushed since their last run**: after every 50
  pushes, or daily for a repository with at least one, and only between `git.maintenance.window` hours if set. A
  repository with no push since its last maintenance is skipped, the weekly cruft repack included. Due maintenance
  and exports run before the controller puts a project to sleep, so they rarely wake one. They hold the repository
  lock and run:
  - `git pack-refs --all --prune`;
  - `git repack -d --geometric=2 --write-midx --write-bitmap-index` (geometric, so a large repository is not
    rewritten each time);
  - `git commit-graph write --reachable --split`;
  - and once a week, a cruft repack that collects unreachable objects with `--cruft --cruft-expiration=2.weeks.ago`.
- **Maintenance leaves the lock pool to pushes.** A maintenance run holds a session-mode lock connection for seconds
  to minutes. At most `git.maintenance.maxConcurrent` (20) runs go at once across the cluster, counted in
  PostgreSQL, so at least 100 of the lock pool's 120 server connections stay free for pushes, merges and API ref
  updates; exports hold the lock only while they list refs. Within a project, maintenance runs one repository at a
  time, as above. Startup validation refuses a `maxConcurrent` above half the lock pool.
- **Readers on other nodes keep their packs.** `repack -d` deletes the packs it replaced, and a reader on another node
  that has such a pack open gets `ESTALE`. NFS "silly rename" protects only readers on the same client. So
  maintenance first hard-links each pack it is about to replace (`.pack`, `.idx`, `.rev`, `.bitmap`) into
  `objects/pack/.stashyard-retired/<time>/`, then repacks. Git treats the hard link as an ordinary file, and readers
  that resolved the old path keep reading through the NFS file handle, whose inode lives on. The retired links are
  deleted after `git.maintenance.packGrace` (1 hour), the longest expected clone. This is an implementation detail to
  verify in phase 2's NFS tests: if `ESTALE` still appears, maintenance uses `repack` without `-d` and deletes the
  replaced packs after the grace period instead.
- `git fsck --connectivity-only` runs monthly and after a stale-lock recovery. Failures are reported, never repaired
  automatically.

**Performance budget** (targets to measure in phase 2 on each provider, not promises):

| Operation | Target, p95 |
| --- | --- |
| No-op fetch, protocol v2, repository with 10,000 refs | under 300 ms |
| Push of one small commit, including hooks, the lock, fsync and the database record | under 1.5 s |
| Clone of a 1 GiB repository with bitmaps | bounded by share throughput, at least 50 MiB/s on Azure SSD at 100 MiB/s provisioned |
| Pull-request diff of up to 1,000 changed files | under 2 s, larger diffs are truncated (below) |
| Server-side merge check (`merge-tree --write-tree`) | under 2 s for 10,000 changed files |

- **Concurrency.** Per project pod, `git.maxConcurrentPacks` (default the number of CPUs × 2) bounds concurrent
  `upload-pack`/`pack-objects` processes, and a queue waits at most 30 s before answering `503`. `uploadpack.allowFilter`
  (partial clone) and protocol v2 are on.
- **Limits.**
  - Diffs are cut at `git.diff.maxLines` (10,000) and `git.diff.maxFiles` (1,000) per page, with a truncation marker.
  - A file larger than `git.maxBrowseSize` (5 MiB) is shown as "too large" and served raw only.
  - A single push is limited to `git.maxPushSize` (5 GiB) and a single object to `git.maxObjectSize` (100 MiB,
    through `receive.maxInputSize` and a pre-receive check). Larger files belong in Git LFS.

### How Git is run

- **The `git` program.** The image ships a git binary built from pinned source: the current Git 2.x release when
  phase 2 lands (2.56.1 today, at least 2.53); the tarball's sha256 is checked in the Dockerfile. It is built with
  `NO_PERL`, `NO_PYTHON`, `NO_TCLTK`, `NO_GETTEXT`, `NO_CURL` and `NO_EXPAT`, so it needs neither remote helpers nor
  the network. zlib is linked statically. Since Git 2.55 the build uses Rust by default; the build stage installs a
  pinned Rust toolchain rather than setting `NO_RUST`, because Git 3.0 makes Rust mandatory
  ([INSTALL](https://github.com/git/git/blob/master/INSTALL)).
- **One image for every pod** (decided, [answer 6](#owner-decisions)). The base changes from
  `distroless/static-debian12` to `gcr.io/distroless/base-nossl-debian13:nonroot`, which adds glibc; distroless now
  publishes only Debian 13 variants
  ([distroless](https://github.com/GoogleContainerTools/distroless/blob/main/README.md)). Main pods and project Git
  pods run the same image, so there is one thing to build, sign, scan and pin. Stashyard itself stays a static
  `CGO_ENABLED=0` binary, and the Trivy-from-source build stage (ADR 0015) stays as it is.
  - **The cost:** the image grows by glibc and git (tens of MB; phase 2b records the exact size), and its CVE
    surface grows by glibc, the Debian 13 base packages and git, on main pods too, which do not run git. That is
    accepted for a single image.
  - **Scanning covers git.** The CI Trivy scan of the image finds glibc and the base through the distroless package
    database. A git built from source is in no package database, so the build also writes a CycloneDX SBOM entry for
    it (`pkg:generic/git@<version>`), and CI checks the pinned version against Git's published security advisories
    and fails on a match. Whether Trivy itself matches the SBOM entry is an [open question](#open-questions). Only `git` (with its builtins `upload-pack`,
  `receive-pack`, `pack-objects`, `merge-tree`, `replay` and so on) is copied. Its `libexec/git-core` is reduced to the
  builtins it needs, without any shell scripts. Git invokes a shell only for aliases, shell-style hooks and configured
  commands, none of which Stashyard uses.
- **No `git http-backend`.** Stashyard implements the smart HTTP protocol itself and runs:
  - `git upload-pack --stateless-rpc` and `git receive-pack --stateless-rpc` for HTTPS, with `--advertise-refs` for
    `info/refs`;
  - plain `upload-pack` and `receive-pack` for SSH.

  Gitea and Forgejo do the same
  ([githttp.go](https://github.com/go-gitea/gitea/blob/main/routers/web/repo/githttp.go)). `GIT_PROTOCOL` passes protocol v2 through. Running the programs directly keeps
  authentication, the per-repository lock, timeouts, concurrency limits, metrics and request bodies in Go, instead of
  in CGI environment variables. Every process runs with a cleared environment, `GIT_CONFIG_NOSYSTEM=1`,
  `HOME=/nonexistent`, a context deadline, and stdout and stderr streamed, never buffered whole.
- **Server-side operations use the git program, not a Go library.**
  - Merges: `git merge-tree --write-tree --merge-base` (Git 2.40) computes the result in a bare repository with no
    working tree. Conflicts come back as an exit status and a list of files.
  - Squash: `merge-tree` then `commit-tree` with one parent.
  - Fast-forward: `update-ref` after an ancestry check.
  - Rebase and merge: `git replay --onto --ref-action=print` (Git 2.44, still marked experimental; since 2.53 it
    updates refs itself unless told to print them) to rewrite the commits, then a fast-forward under the lock.

  If `git replay`'s interface changes, the fallback is a `merge-tree` per commit, a cherry-pick done with
  `commit-tree`. Diffs come from `git diff-tree` and `git diff` with `--numstat` and `-z`, files from `cat-file --batch`
  and `ls-tree -z`.
- **go-git is rejected** for both serving and merging. It has no three-way merge, its server side lags behind
  protocol v2 and the fsync and lockfile behaviour above, and a second Git implementation writing to the same
  repositories is a second set of NFS bugs.

### SSH

- **Built in, with `golang.org/x/crypto/ssh`** (v0.62.0), which is already a dependency. The SSH listener runs on
  the main pods, which authenticate the key and then carry the session to the project's Git pods (see
  [Project Git pods](#project-git-pods)). Port `git.ssh.port` defaults to 7999,
  Bitbucket's default, so imported clone URLs keep their port.
  - Only public-key authentication.
  - The user is always `git`. The key identifies the Stashyard user, looked up by its SHA-256 fingerprint in
    `ssh_keys`.
  - Only `exec` requests for `git-upload-pack '<path>'`, `git-receive-pack '<path>'` and `git-upload-archive` are
    accepted. No shell, no port forwarding, no agent forwarding.
  - Accepted key types: Ed25519, ECDSA (P-256, P-384, P-521) and RSA of at least 2048 bits, signed with
    `rsa-sha2-256` or `rsa-sha2-512` (never `ssh-rsa`/SHA-1). `x/crypto/ssh` supports all of these as host key
    algorithms too.
    - **2048-bit RSA is allowed**, so that the many 2048-bit keys a Bitbucket import brings keep working. The
      signature algorithm, not the key size, was the broken part of `ssh-rsa`.
    - New 2048-bit RSA keys added through the portal or the API get a warning recommending Ed25519.
    - `git.ssh.minRSABits` (default 2048) can raise the floor. Keys below it are refused at upload, and the importer
      lists the ones it skipped in its report.
- **OpenSSH is rejected.** It would need `sshd`, root for privilege separation, an `AuthorizedKeysCommand` helper and
  a shell. None of these fits the image, and each would duplicate authentication.
- **Host keys are shared by every main pod.** At first start, under an advisory lock, one main pod generates an Ed25519 key, an
  ECDSA P-256 key and an RSA 3072 key. It stores them in `ssh_host_keys`, with the private key sealed by the secret
  box. Every main pod loads the same keys, so a client sees the same host key whichever pod the load balancer picks.
  - Operators can supply their own keys, for example the keys of the Bitbucket server being replaced, through
    `stashyard admin git host-key import`. Users' `known_hosts` then keep working after the move.
  - Rotation: adding a key of another type is safe. Replacing a key of the same type breaks `known_hosts`.
    `x/crypto/ssh` has no implementation of OpenSSH's `hostkeys-00@openssh.com` rotation extension, so rotation is a
    documented manual step in v1.
- **Load balancer.** TCP passthrough on the SSH port. TLS or HTTP proxying cannot carry SSH.
  - `git.ssh.proxyProtocol: true` accepts the PROXY protocol v1/v2 header (`github.com/pires/go-proxyproto` v0.16.0,
    Apache-2.0), so the audit log has the client's address,
    and the load balancer must then send it.
  - Idle timeouts: the server sends a `keepalive@openssh.com` global request every 30 s (`x/crypto/ssh` has no
    built-in server keepalive), so a clone that waits on the server, for example while `pack-objects` counts
    objects, is not cut by a load balancer idle timeout. AWS NLB drops idle TCP flows after 350 s by default
    (configurable from 60 to 6,000 s,
    [NLB](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/update-idle-timeout.html)); Azure Load
    Balancer after 4 minutes by default (4 to 100,
    [Azure LB](https://learn.microsoft.com/en-us/azure/load-balancer/load-balancer-tcp-reset)). The Helm chart
    adds a `LoadBalancer` Service for port 7999 next to the HTTP one.
  - Shutdown: `/readyz` turns false, the listener closes, and running sessions get `server.shutdownTimeout` to finish.
  - Limits: `git.ssh.maxSessions` per main pod (default 500), 3 authentication attempts per connection, and a 30 s
    handshake deadline.

### Authentication, identities and audit

- **HTTPS.** HTTP Basic with any username and an API key as the password (`sy_...`), or a local or LDAP password with
  lockout, as today. Bearer API keys work too. Portal sessions work for the web UI and its API calls only, never for
  git.
- **SSH keys** are added on the user's profile (`/api/v1/users/me/ssh-keys`, the portal, and Bitbucket's
  `/rest/ssh/1.0/keys`), at most 50 per user. A key belongs to exactly one user. Disabling a user disables their keys
  immediately, through the same `NOTIFY` that drops cached users.
- **Bots.** `users.bot` (boolean) marks service accounts used by automation and AI agents. The portal and the REST
  API show a bot badge (Bitbucket JSON: `"type": "SERVICE"`, plus `"stashyardBot": true`). Rules can treat bot
  approvals differently (below). Only service accounts can be bots.
- **Audit.**
  - Pushes (per ref: old, new, forced or not), branch and tag changes, pull-request state changes, approvals, merges,
    permission changes, SSH key changes, rules-file changes and imports all go to `audit_log`, with
    `details.git = {project, repo}`.
  - Every fetch is counted in metrics. Fetches are not audited per request, because there are too many; they are
    sampled at `git.audit.fetchSampleRate`, 0 by default.

### Pull requests

- **Shape.** A pull request has a per-repository number (Bitbucket's `id`), a title, a description, a source branch, a
  target branch, an author, reviewers and participants, a state (`OPEN`, `MERGED`, `DECLINED`), a draft flag and an
  optimistic-locking `version`. Every update must send the version, as in Bitbucket, and a stale version answers
  `409`. Source and target are in the same repository, because v1 has no forks.
- **PR refs.** Stashyard keeps `refs/pull-requests/<n>/from` (the source head) up to date, so CI can fetch a pull
  request even after its branch is deleted, and the commits stay reachable after a merge or decline. Bitbucket has
  not created `refs/pull-requests/<n>/merge` since 7.0
  ([7.0 notes](https://confluence.atlassian.com/display/BitbucketServer/Bitbucket+Server+7.0+release+notes)), and
  Stashyard does not either: the trial merge is kept under `refs/stashyard/pr/<n>/merge`, which is not advertised.
- **Rescoping.** A push to the source or target branch updates the pull request in the `committed` hook transaction:
  - a `RESCOPED` activity records the added and removed commits;
  - with `git.pr.resetApprovalsOnChange` (per repository, default on) approvals are reset, `rules.yaml` can narrow
    this to code owners of changed files, and "needs work" stays;
  - the trial merge is recomputed asynchronously.
- **Reviews.** A participant's status is `UNAPPROVED`, `APPROVED` or `NEEDS_WORK`, with the commit they reviewed. The
  author cannot approve their own pull request.
- **Comments.**
  - General comments, replies, and inline comments anchored to a file and line of a diff: `path`, `line`, `lineType`
    `ADDED`/`REMOVED`/`CONTEXT`, `fileType` `FROM`/`TO`, `fromHash` and `toHash`, `diffType`.
  - A comment whose anchor no longer matches the latest diff is shown as outdated with its original diff, as Bitbucket
    does.
  - A **task** is a blocker comment: `severity: BLOCKER`, with state `OPEN` or `RESOLVED`, Bitbucket's model since
    the `/blocker-comments` endpoints.
  - Text is Markdown, rendered with raw HTML escaped. `@user` mentions notify, through webhooks and e-mail where
    configured.
- **Build statuses** are per commit and key: `SUCCESSFUL`, `FAILED`, `INPROGRESS`, `CANCELLED` and `UNKNOWN`
  (Bitbucket 10.2's enum; the legacy `/rest/build-status/1.0` endpoint accepts only the first three), with name, URL, description, ref, build number, duration and test results. A pull request
  shows the statuses of its source head.
- **Merge checks**, each on or off per repository (and per branch through `rules.yaml`), all evaluated under the
  repository lock just before a merge:
  1. Minimum approvals: count, and optionally "from code owners" or "from humans".
  2. Builds green: every status on the source head `SUCCESSFUL`, and at least `n`, or the named required build keys
     (Bitbucket's required builds), present and successful.
  3. No `NEEDS_WORK`.
  4. All tasks resolved.
  5. The checks `rules.yaml` adds for the target branch.

  `GET .../merge` returns every vetoing check with a message, Bitbucket's `vetoes`.
- **Merge strategies.** Each repository has an allowed set and a default among `merge-commit` (`--no-ff`), `squash`,
  `ff-only` and `rebase-merge` (rebase onto the target, then fast-forward). Bitbucket's strategy ids map as follows,
  in the REST API (`settings/pull-requests`, and `strategyId` on merge) and in the importer:

  | Bitbucket id | Bitbucket meaning | REST API | Importer |
  | --- | --- | --- | --- |
  | `no-ff` | always a merge commit | `merge-commit` | `merge-commit` |
  | `ff` | fast-forward if possible, otherwise a merge commit | `400` | `merge-commit`, reported |
  | `ff-only` | fast-forward only | `ff-only` | `ff-only` |
  | `squash` | one squashed commit | `squash` | `squash` |
  | `squash-ff-only` | squash, only if the target has not moved | `400` | `squash`, reported |
  | `rebase-ff-only` | rebase, then fast-forward | `rebase-merge` | `rebase-merge` |
  | `rebase-no-ff` | rebase, then a merge commit | `400` | `rebase-merge`, reported |

  - A `400` names the supported ids. The importer never fails a repository on an unmapped id: it uses the mapping
    above and lists each repository and id in its report. If the repository's default was unmapped, the mapped
    strategy becomes its default.
  - The merge commit message has a Bitbucket-like default template and can be overridden per merge.
  - The merge is done as described under [How Git is run](#how-git-is-run), then the target ref is updated with its
    expected old value under the lock.
- **Branch protection.**
  - The default branch (`main` unless set otherwise) is protected from creation:
    - no force-push;
    - no deletion;
    - no direct push: changes only through a merged pull request.
  - A `REPO_ADMIN` can relax each of these, per repository, with an audit entry and a reason. Project admins can set
    the default for new repositories.
  - The restrictions match Bitbucket's restriction types `read-only`, `no-deletes`, `fast-forward-only` and
    `pull-request-only`, with exemptions for users and groups.
  - Other branches get rules from `rules.yaml` and from admin-set restrictions (Bitbucket's branch permissions API).
- **Draft pull requests** cannot be merged. Reviewers are not notified until the pull request is ready.
- **Auto-merge.** Bitbucket's `auto-merge` endpoint, which merges when all checks pass, is out of v1 and answers
  `404`. It is listed under future work.

### The rules file: `.stashyard/rules.yaml`

**Where and when it applies.**

- **It is read from the pull request's target branch** (decided, [answer 8](#owner-decisions)): the target branch's
  head at evaluation time, falling back to the default branch's file when the target has none, so a release branch can
  carry its own rules.
- **A pull request cannot weaken its own rules.** The file is never read from the source branch, so a change to
  `rules.yaml` in a pull request takes effect only after it is merged, and that pull request is itself checked
  against the target's current rules.
- **This differs from DevSensei,** which reads its file from the default branch only. An imported `devsensei.yaml`
  keeps its behaviour as long as only the default branch has a `rules.yaml`; the importer's report says so.
- Parsed results are cached per blob id (`git_rules_cache`).
- A file that does not parse or validate blocks merges into that branch, with the validation errors as the veto
  message, as DevSensei does for an invalid file. The push that introduces it is not refused, because refusing would
  stop people fixing it.
- Admin-set checks and default branch protection are a floor: `rules.yaml` can only add requirements, never remove
  them.
- A change to `.stashyard/rules.yaml` is itself a path rule: unless the file names other owners for `.stashyard/`,
  it needs a `REPO_ADMIN`'s approval.

**Schema sketch, version 1.** The JSON Schema is published at `/api/v1/git/rules-schema.json` for editors, as
DevSensei publishes its own.

```yaml
version: 1

groups:                          # named sets of users and groups, used below
  payments: ["@alice", "@bob", "@@payments-team"]   # @user, @@group (a Stashyard group)

codeOwners:                      # last matching line wins, as CODEOWNERS and DevSensei
  - path: "**"
    owners: ["@@platform"]
  - path: "services/payments/**"
    owners: ["@@payments"]
  - path: "!services/payments/fixtures/**"          # exclusion

branches:
  - match: "main"                # glob over the target branch; "regex:" prefix for a regular expression
    mergeStrategies: [squash, merge-commit]
    defaultStrategy: squash
    checks:
      minApprovals: 2
      codeOwnerApprovals: 1      # per owned path touched: at least one owner approves
      requireHumanApproval: true # bot approvals do not count toward the above
      buildsGreen: {minSuccessful: 1, required: ["ci/build", "ci/test"]}
      noNeedsWork: true
      tasksResolved: true
      custom:                    # small expression language, as DevSensei's merge checks
        - title: "Title names a Jira key"
          check: "title ~= regex('[A-Z]+-[0-9]+.*')"
  - match: "release/*"
    protect: {forcePush: false, delete: false, pullRequestOnly: true}
    checks: {minApprovals: 1, buildsGreen: true}

defaultReviewers:
  - target: "main"
    source: "feature/**"         # optional
    paths: ["docs/**"]           # optional: only when the pull request touches these
    reviewers: ["@@docs"]
    pick: {random: 1}            # optional: all (default), random: n
  - target: "*"
    reviewers: codeOwners        # add the owners of the changed paths

tags:
  - match: "v*"
    protect: {delete: false}    # not even admins delete release tags; tags never move (above)

bots:
  approvalsCount: false          # bot approvals never count toward minApprovals
  mayApproveOwn: false           # a bot may not approve a pull request it authored (always false for humans)
  mayMerge: ["@renovate-bot"]    # bots allowed to press merge; others are refused
```

- **The expression language for `custom` checks.**
  - Attributes: `title`, `description`, `source`, `destination`, `draft`, `author`, `author.bot`, `approved-by`,
    `changed-files`, `open-tasks` and `builds.successful`.
  - Operators: `=`, `!=`, `~=` (a glob, or `regex('...')`) and `~!=`, plus `count()`, `not`, `and` and `or`.
  - It is parsed into an AST and evaluated in Go, with no code execution, at most 64 nodes and 1 ms per check.
- **Limits:** the file is at most 256 KiB, with 500 `codeOwners` lines and 100 branch entries. Globs are compiled with
  the existing `internal/pathmatch`.

**The `devsensei.yaml` importer** converts DevSensei's file into `.stashyard/rules.yaml`: groups, code owners,
destination conditions, approval, build and task checks, custom checks over supported attributes, and default
reviewers. What does not map (DevSensei's actions such as comments, checklists and auto-merge, `includes`,
`run-schedule`, Jira attributes) is listed in a report, and the result is proposed as a pull request, never applied
silently. DevSensei's format and the full mapping are in [Appendix C](#appendix-c-the-devsenseiyaml-mapping).

### The Bitbucket DC REST API subset

**Base paths.**

- Served at the server root under `/rest/`, so clients configured with `https://<host>` work unchanged.
- `1.0` and `latest` are both accepted, as Bitbucket accepts both.
- JSON shapes, paging (`start`, `limit` up to 1,000, `size`, `isLastPage`, `nextPageStart`, `values`) and the error
  shape (`{"errors":[{"context","message","exceptionName"}]}`) follow Bitbucket Data Center **10.2**, the current
  long-term support release (decided, [answer 9](#owner-decisions)). Stashyard reports **10.2.11**, the latest 10.2
  bug-fix release (6 December 2026), from Atlassian's
  [download archive feed](https://dc-downloads-admin.services.atlassian.com/api/1.0/public/downloads/feeds/archived/stash.json);
  10.2 is marked LTS in the [release notes](https://confluence.atlassian.com/bitbucketserver/bitbucket-data-center-release-notes-872139866.html)
  and on Atlassian's [enterprise releases](https://confluence.atlassian.com/enterprise/atlassian-enterprise-releases-948227420.html)
  page. The OpenAPI description is `https://dac-static.atlassian.com/server/bitbucket/10.2.swagger.v3.json` (365
  paths). The 11.0 description adds five paths (attachments, change-author settings, the x509 signing certificate and
  indexing threads), none of them in the v1 subset, and the build-status `state` enum is the same in both.

**The v1 endpoint list** is in [Appendix A](#appendix-a-bitbucket-rest-api-v1-endpoints): projects and their
permissions, repositories (search, create, move, delete) and their permissions, branches, tags, commits, files and
diffs, build status, pull requests with reviewers, comments and tasks, the dashboard, pull-request settings, default
reviewers, required builds, branch permissions, webhooks, and users with their SSH keys.

**Not in v1, answering `404` with a message:**

- forks and personal repositories;
- mirroring and `/rest/mirroring`;
- Code Insights reports and annotations (`/rest/insights`);
- comment reactions, suggestions and `apply-suggestion`;
- `auto-merge`, `rebase` (`/rest/git/1.0/.../rebase`) and commit comments;
- deployments;
- repository and project access keys (`/rest/keys`) and HTTP access tokens (`/rest/access-tokens`);
- admin users and groups (users come from Stashyard's own identity);
- labels, secret scanning and rate-limit settings.

Access keys and HTTP access tokens map onto Stashyard service accounts and scoped API keys, which the importer creates.

**Authentication** under `/rest/`: Basic with an API key or a password, and Bearer with an API key. Bitbucket HTTP
access tokens cannot be verified here and answer `401` ("create a Stashyard API key"). The hidden-equals-missing rule
applies, as above.

**Compatibility test plan.**

- **Contract tests.** Golden JSON for every v1 endpoint and its errors, generated from the schemas of the same
  10.2 OpenAPI description that sets the reported version, and reviewed by hand, with placeholder data only (`example.org`, `ENG/example-repo`, `owner@example.com`), as ADR 0020 did.
  No captures from a real Bitbucket are used.
- **Real clients in CI**, against a kind cluster with two main pods and project Git pods, at pinned versions with recorded checksums:
  - `atlassian-python-api` (its `Bitbucket` class): projects, repositories, branches, pull requests, comments, tasks,
    participants and merge;
  - `gfleury/go-bitbucket-v1`, a Go client generated for REST 1.0: the same, from Go;
  - Renovate, with its `bitbucket-server` platform, run once against a fixture repository: it opens, updates and
    auto-merges a pull request through build status, which covers the default-reviewers and build-status calls bots
    make;
  - the Jenkins Bitbucket Branch Source plugin, in a `test/live` job (Jenkins is heavy for every CI run): branch and
    pull-request discovery, webhook registration and build status;
  - stock `git` (the CI image's version and the oldest supported, 2.30) over HTTPS and SSH, protocol v0 and v2, with
    shallow and partial clones;
  - Git Credential Manager, configured for a Bitbucket DC host (it supports only Basic for Data Center), as a smoke
    test with an API key as the password;
  - in `test/live`, not on every CI run: the Atlassian-supported Jenkins Bitbucket Server Integration plugin, the
    `bkt` CLI ([avivsinai/bitbucket-cli](https://github.com/avivsinai/bitbucket-cli), which supports Data Center and
    ships an MCP server), Atlassian for VS Code's Bitbucket DC support, and two community MCP servers for Bitbucket
    DC ([b1ff/atlassian-dc-mcp](https://github.com/b1ff/atlassian-dc-mcp) and
    [pdogra1299/bitbucket-mcp-server](https://github.com/pdogra1299/bitbucket-mcp-server)), so AI agents already
    built for Bitbucket DC are checked unchanged.
- **AI agents.** An MCP client test (below) and a scripted agent run, with a recorded tool-call transcript, that
  clones, branches, commits, pushes, opens a pull request, comments and merges, all with a bot service account.
- Every client is a pinned release whose checksum is recorded, run in its own empty directory, as ADR 0020's JFrog
  CLI job does. Licences: `atlassian-python-api` and the Bitbucket Server Integration plugin Apache-2.0,
  `go-bitbucket-v1`, Branch Source, Git Credential Manager and `bkt` MIT, Renovate AGPL-3.0 (run as a tool, never
  linked).

### MCP for every repository type

- **Spec revision.** The current MCP specification is **2026-07-28**
  ([specification](https://modelcontextprotocol.io/specification/latest)). It removes sessions, `Mcp-Session-Id`, the
  `initialize` handshake, the HTTP `GET` stream and `Last-Event-ID` resumability. Each request carries its protocol
  version and client capabilities in `_meta`. Servers implement `server/discover` and no longer send requests to
  clients. This suits stateless nodes behind a load balancer without sticky sessions exactly.
- **Library.** The official Go SDK, `github.com/modelcontextprotocol/go-sdk`, v1.9.1 (released 2026-12-07; MIT for
  existing code, Apache-2.0 for new contributions).
  - It supports 2026-07-28 and negotiates down to 2025-11-25 and earlier.
  - On streamable HTTP, 2026-07-28 is offered only with `StreamableHTTPOptions{Stateless: true}`, which Stashyard sets.
    Older clients then fall back to the 2025-11-25 behaviour, still without server-side session state.
  - Tools are registered with `mcp.AddTool[In, Out]`, which infers JSON Schemas from Go types.
  - Hand-rolling the protocol was considered and rejected: the 2026-07-28 change shows how fast the protocol moves, and
    the SDK tracks it.
  - `mark3labs/mcp-go` (MIT) does not claim 2026-07-28 support.
- **Endpoint.** `POST /mcp`, one endpoint for all repository types, behind the gate `mcp.enabled` (off by default).
  - `GET` and `DELETE` answer `405`.
  - The SDK does not check `Origin` by default. Stashyard wraps the handler with `net/http`'s cross-origin protection
    and refuses browser origins other than `server.publicURL`.
  - Request bodies are capped at 4 MiB. A per-principal rate limit (`mcp.rate`, 20/s, burst 40) answers `429`.
- **Authentication:** OAuth for interactive apps and bearer API keys for bots (decided, [answer 7](#owner-decisions));
  see [MCP authorization](#mcp-authorization) below. Git tools are answered by the project's Git pods, routed like any
  other Git request.
- **Tool discovery is filtered.** A caller sees only the tools their key or token allows: a read-only key, or a token
  without a write scope, gets no write tools.
  Every result is checked again on call. Tool annotations mark `readOnlyHint` and `destructiveHint`. Results carry
  `structuredContent` with an `outputSchema`, plus a text copy for older clients. Lists are paged with an opaque
  `cursor` and at most 100 items.
- **The tool set** is in [Appendix B](#appendix-b-mcp-tools): read tools for repositories, artifacts, images,
  vulnerabilities and builds; property and delete tools for artifacts; Git project, repository, content and write
  tools; pull-request read and write tools; build status; and `rules_validate`. Each tool needs the permission the
  same action needs in the portal.
- **No upload tool in v1.** Binary uploads through JSON-RPC are a poor fit. Native clients and the REST API remain the
  way to publish. MCP tools never return secrets, tokens or credentials of remote repositories.
- **Clients tested in CI:**
  - the Go SDK's own client;
  - FastMCP 4 (Python, `Client(url, auth=<key>)`; FastMCP 2 clients speak the same streamable HTTP and bearer header);
  - MCP Inspector v2 in CLI mode (`--transport http --header`);
  - Claude Code (`claude mcp add --transport http ... --header "Authorization: Bearer ..."`), as a manual release
    check.

  Each runs `server/discover` or the older `initialize`, lists tools with a read-only key and a write key, and calls
  one tool of each area across both main pods of the kind cluster (no affinity). The OAuth flow is tested with the Go
  SDK's client and MCP Inspector against a test OIDC provider (Dex), including a Client ID Metadata Document client,
  a wrong-audience token refused, a refresh-token reuse revoking the family, and a step-up on `insufficient_scope`.

#### MCP authorization

OAuth is in v1 ([answer 7](#owner-decisions)), following the MCP authorization specification of 2026-07-28
([authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)), for interactive
AI apps such as Claude Desktop and IDEs. Bearer API keys stay, for headless bot accounts.

- **Roles.** `/mcp` is an OAuth 2.1 resource server. Stashyard also runs the authorization server for it, at its own
  origin (`/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, and metadata at
  `/.well-known/oauth-authorization-server`, RFC 8414). The authorization server signs the user in through
  Stashyard's existing login, that is the configured SSO/OIDC provider (ADR 0011), and issues tokens for Stashyard
  only.
  - The SSO provider's own tokens are never accepted at `/mcp`: the spec forbids a server to accept or pass through
    tokens not issued for it, and provider tokens do not name Stashyard as their audience.
  - Using the SSO provider directly as the authorization server was rejected: providers differ on RFC 8707 resource
    indicators and Client ID Metadata Documents, and Stashyard would still have to map their scopes onto its
    permissions.
- **Protected resource metadata (RFC 9728).** Required by the spec. Served at
  `/.well-known/oauth-protected-resource/mcp` and at `/.well-known/oauth-protected-resource`, with `resource` set to
  the canonical URI `https://<host>/mcp`, `authorization_servers: ["https://<host>"]`, `scopes_supported` and
  `bearer_methods_supported: ["header"]`. A request without a valid token gets `401` with
  `WWW-Authenticate: Bearer resource_metadata="...", scope="..."`.
- **Audience and resource indicators (RFC 8707).** Clients must send `resource` in the authorization and token
  requests. The authorization server refuses a `resource` other than the canonical `/mcp` URI, and records it on the
  token. `/mcp` accepts only tokens whose recorded resource is its own canonical URI; any other token gets `401`.
- **Tokens.** Opaque, random, stored hashed in `oauth_tokens` like API keys, so they are revocable at once and
  checked without a call elsewhere. Access tokens live 1 hour. Refresh tokens live 30 days and rotate on each use; a
  reused refresh token revokes its whole family. Disabling a user revokes their tokens through the same `NOTIFY`
  that drops cached users. PKCE with `S256` is required, redirect URIs must match exactly (any port on loopback, for
  native apps, as OAuth 2.1 allows), and authorization responses carry `iss` (RFC 9207), advertised with
  `authorization_response_iss_parameter_supported: true`.
- **Scopes cap Stashyard permissions; they never add to them.** A call is allowed only if the user's permissions and
  the token's scopes both allow it.

  | Scope | Allows |
  | --- | --- |
  | `artifacts:read` | the read tools for packages, images, vulnerabilities and builds |
  | `artifacts:write` | property changes and deletes, still subject to the user's `annotate` and `delete` |
  | `git:read` | Git and pull-request read tools |
  | `git:write` | branch, tag and commit tools; pull-request create, update, comment, task and review tools |
  | `git:merge` | `pr_merge` and `pr_decline` |

  `scopes_supported` in the protected resource metadata lists all five, as RFC 9728 defines it: the scopes a client
  may request. The `scope` of a `401` challenge is the minimal set, `artifacts:read git:read`, which the spec tells
  clients to request first. A call that needs more answers `403` with `error="insufficient_scope"` and every scope the call needs, so the client can step up in
  one round trip. Tool discovery shows only the tools the token's scopes and the user's permissions allow.
- **Client registration.**
  - **Client ID Metadata Documents: supported**, and advertised with `client_id_metadata_document_supported: true`,
    as the spec recommends for clients with no prior relationship with the server. The authorization server fetches
    the `client_id` URL through the existing SSRF guard (`remote.CheckPublicHost`, public HTTPS hosts only, 5 s,
    64 KiB), checks that its `client_id` equals the URL and that the redirect URI is listed, caches it by its HTTP
    cache headers, and shows its `client_name` and host on the consent page. Admins can restrict which hosts may act
    as clients (`mcp.oauth.allowedClientHosts`, empty for any).
  - **Pre-registration: supported.** Admins register clients in the portal or `/api/v1/oauth/clients`, for clients
    that support neither of the others.
  - **Dynamic Client Registration (RFC 7591): not supported.** It is deprecated as of 2026-07-28, kept only for
    authorization servers without Client ID Metadata Documents, which Stashyard's has. It would also open an
    unauthenticated endpoint that anyone can use to create clients. A client that can only register dynamically is
    pre-registered by an admin instead.
- **API keys.** `Authorization: Bearer sy_...` keeps working on `/mcp`, checked by the same verifier; key scopes and
  read-only keys apply as before. This holds for **every principal's keys, people's included**, as people's API keys
  work on every other Stashyard API; headless bot service accounts are the intended use. The docs recommend OAuth for
  people's interactive apps, because its tokens expire, belong to one client and carry scopes. An admin can limit API
  keys on `/mcp` to service accounts (`mcp.apiKeys: service`; the default is `all`). An `sy_` prefix tells the two
  token kinds apart. API keys are not OAuth tokens and are never issued by the authorization server.
- **The Go SDK** provides the bearer middleware (`auth.RequireBearerToken` with a `TokenVerifier`); the authorization
  server is Stashyard's own code, a few endpoints on its existing login and key storage.

### Code search

Cross-repository code search is in version 1 (the owner's decision of 2026-12-17, [answer 16](#owner-decisions)). It
answers "where is this string or pattern used, in every repository I can read", across 20,000 to 60,000
repositories, in well under a second, without waking any project and without loading PostgreSQL. Exact search of one
repository at any ref stays `git grep`, run live in the project pod.

**The engine: Zoekt, embedded.** [Zoekt](https://github.com/sourcegraph/zoekt) (Apache-2.0, a Go library and set of
commands, maintained by Sourcegraph) builds a positional trigram index over file contents and names, in immutable
**shards**, and answers literal, regular-expression and symbol queries from them. Its regular expressions are Go's
`regexp` (RE2 semantics: linear time in the input, no backreferences, no catastrophic backtracking), so no query can
take time exponential in its text. Stashyard links Zoekt as a library, pinned to a commit and vendored as a Go module,
and puts its own query language, permissions and API in front of it; Zoekt's own web server and gRPC API are not
exposed. GitLab's exact code search and Sourcegraph use the same engine (see [Other Git servers](#other-git-servers)).

**Search pods.** A separate StatefulSet, `stashyard-search`, with the same image, started as `stashyard search`,
runs only when `git.search.enabled` is on (the default when `git.enabled` is on).

- **How big.** Zoekt's design notes put shards at about 3 to 3.5 times the text they index
  ([design](https://github.com/sourcegraph/zoekt/blob/main/doc/design.md)); GitLab, which runs Zoekt, sees a steady
  state of about half the repositories' Git size and asks for three times the Git size per replica as headroom
  ([Zoekt](https://docs.gitlab.com/integration/zoekt/)). Git size counts compressed history, the index only the
  indexed branches' text. At the target, for example 60,000 repositories with 5 MiB of indexable text each on the
  default branch (most repositories are small; extra branches add only the files that differ) is about 300 GiB of
  text and about 1 TiB of shards per search set, spread over its pods, plus room for one repository's rebuild per
  worker. Phase 9 measures the ratio on its 60,000-repository sizing fixture, phase 10 checks it again on the first
  imported Bitbucket instance, and the sizing guide gives the formula: `3.5 × indexed text × sets`, plus 20 %.
- **Where the index lives.** Each search pod holds its shards on **its own PVC**, a `ReadWriteOnce` block volume
  (Azure Disk or EBS gp3, `git.search.storageClass`), which Zoekt memory-maps. **The index is never in PostgreSQL and
  never on the project Git shares**, whose NFS mounts are the wrong place for memory-mapped random reads and whose
  quota is the project's.
- **Partitions.** Repositories are spread over the pods of a search set by rendezvous hashing of the repository id,
  so each pod indexes and serves a disjoint part. Changing the number of pods moves about `1/n` of the repositories,
  which are re-indexed on their new owner (below).
- **High availability.** `git.search.sets` (default 1) runs that many complete copies of the index, each a
  StatefulSet of `git.search.replicas` pods. Main pods send each query to one healthy set and fail over to another.
  With one set, a lost pod or PVC makes its partition's results missing, which the answer says
  (`"partial": true`, with the missing share), until the partition is rebuilt from Git. Lost shards are never
  restored from a backup: Git is the source, and a rebuild is a re-index. **Production installs should run
  `sets: 2`**, so a lost volume, an upgrade or a format change costs no search at all; one set suits small or test
  installs.
- **Rebuild time.** A full rebuild of one set at the target, estimated before phase 9 measures it: 200 projects woken
  4 at a time (`rebuildWakes`) at 10 to 30 s each is under half an hour of wake time, which overlaps the indexing;
  indexing is the bound. At an assumed 1 to 2 s per repository (a shallow fetch and the index build of about 5 MiB
  of text) and 6 workers (3 pods × 2), 60,000 repositories take about 3 to 6 hours; raising `workers` to 4 per pod
  for the rebuild halves that, as CPU allows. A lost single pod rebuilds only its third, about 1 to 2 hours. During a
  rebuild, `sets: 2` keeps answering from the other set.
- **Network.** A NetworkPolicy lets only main pods reach search pods, on the internal port. Search pods reach the
  main pods' internal port (to fetch content, below), PgBouncer, and the cluster DNS, and nothing else; they never
  reach project pods directly.

**What is indexed.**

- The **default branch** of every repository, plus extra branches matching the repository's
  `search_branches` patterns (for example `release/*`; set per repository by `REPO_ADMIN`, with a project default),
  at most `git.search.maxBranches` (8) per repository. Zoekt stores branches as a bit mask and allows at most 64, and
  files that are the same on several branches are indexed once.
- Text files up to `git.search.maxFileSize` (1 MiB). Binary files (Zoekt's check for NUL bytes and invalid UTF-8)
  and larger files are skipped, with their names still searchable. A repository whose indexable content passes
  `git.search.maxRepoSize` (2 GiB) is skipped with status `too_large`, shown in the portal; it stays searchable with
  `git grep`.
- Symbols, if `git.search.ctags` is on (off by default): Zoekt's ctags integration with universal-ctags, which the
  image then carries, run with a timeout per file. `sym:` queries need it.
- Archived repositories are indexed.
- **Deleted repositories leave the index at once**, not after `git.deleteGrace`: the `DELETE` removes the
  repository from every query's filter in the same transaction (deleted repositories are never in it, admins
  included), and sets a purge on its `git_search_index` rows, which every search set's owner pod carries out within
  seconds of the `NOTIFY` (and the hourly reconcile against `git_repositories` catches any it missed). A repository
  restored within the grace period is re-indexed.
- **Reindex or purge now.** An admin action (portal and `POST .../search/reindex` or `.../search/purge` on the
  repository, `REPO_ADMIN`, audited) re-indexes a repository at once, skipping the debounce, or removes its shards
  from every set and keeps it out of the index until re-enabled.
- **A pushed secret is not gone when the index forgets it.** Purging the index hides it only from search. Its
  blobs also live in the repository's objects, in every ref and reflog that still reaches them, in the packs
  maintenance retires, in backups, and in the bundle export chains. **Rotating the secret comes first**; removing it
  for real then takes, in order:
  1. rewriting history (for example with `git filter-repo`) and force-pushing every affected branch and tag;
  2. declining or deleting the pull requests whose `refs/pull-requests/<n>/*` refs reach the old commits, and
     deleting or recomputing their trial-merge refs (`refs/stashyard/pr/<n>/merge`);
  3. an admin **"prune now"** maintenance run, under the repository lock, that runs `git reflog expire
     --expire-unreachable=now --all` first (with `core.logAllRefUpdates` the reflogs keep old tips reachable), then
     `git gc --prune=now` with no cruft pack, and then deletes the hard-linked retired packs under
     `objects/pack/.stashyard-retired/` at once instead of after `packGrace` (1 hour);
  4. purging the export chains in the export repository that hold the objects (the next export starts a full
     chain);
  5. the storage snapshots, AWS Backup recovery points or Azure share snapshots taken since the push hold the secret
     until they expire; Stashyard cannot edit them, so the operator deletes them if the secret must not survive there.

  The operations docs give that procedure step by step, written with phase 9.

**Indexing after a push, without waking anyone.** Indexing reads content only from projects that are already awake,
because it starts from a push.

1. The `post-receive` hook, in the project pod, sets `wanted_at` on the repository's `git_search_index` rows when an
   indexed branch moved, in the same transaction as the `git_ref_changes` row, and sends a `NOTIFY`. Ref changes
   through the API, merges and branch deletions do the same.
2. The search pod that owns the repository claims the row with `FOR UPDATE SKIP LOCKED` under a lease (ADR 0006),
   after a debounce of `git.search.debounce` (30 s), so a burst of pushes is indexed once. `git.search.workers` (2
   per pod) run at a time.
3. It fetches the indexed branches' tips **shallow** (protocol v2 `fetch` with `deepen 1`), through a main pod's
   internal Git endpoint with a 60 s internal token for the `search-indexer` principal: read-only, upload-pack only,
   for that one repository. The image's git has no network transport (`NO_CURL`, `protocol.allow=never`; see
   [How Git is run](#how-git-is-run)), so the fetch is **Stashyard's own Go smart-HTTP client**, the importer's
   pkt-line code: it streams the pack into `git index-pack --stdin --fix-thin` in a temporary bare repository on the
   search pod's PVC, writes the refs and the `shallow` file itself, and runs no transport. The main pod routes the
   request to the project pod like any fetch. The project is awake, because it was pushed to seconds ago; due index jobs run
   before the controller puts a project to sleep, as maintenance and exports do.
4. It builds the repository's new shards with Zoekt's Git indexer from that repository, swaps them in atomically
   (write, `fsync`, rename, then delete the old ones), deletes the temporary repository, and records the indexed
   commit per branch, the shard size and `indexed_at`. Shards hold only the indexed tips, so after a **force-push**
   the re-index drops everything that only the old tips reached.

Rebuilds are the only indexing that can find a project asleep: a lost PVC, a new set, a moved partition, a change of
branch patterns or of Zoekt's index format. They are **background wakes**: queued behind every wake for a waiting
request under `git.project.maxStarting`, at most `git.search.rebuildWakes` (4) projects at a time, one project's
repositories together, and they do not count as activity, so the project goes back to sleep as soon as its due
background work is done instead of after `idleTimeout`. A full rebuild of 200 projects is therefore 200 short wakes
spread over the rebuild, not 200 projects awake for two hours. Indexing from the daily bundle exports instead, which
would need no wake, was rejected: the index would be up to a day old after every rebuild, and applying bundle chains
costs more than a shallow fetch.

**Staleness.** A search answers from the last indexed commit, normally a minute or less behind a push. Each result
carries its repository's indexed commit, and the portal marks repositories whose branch has moved since
(`git_ref_changes` is newer than `indexed_at`). `stashyard_search_index_lag_seconds` (oldest `wanted_at` still
waiting) has an alert rule at 15 minutes. A repository that fails to index keeps its previous shards and shows the
error; retries back off up to an hour.

**Permissions: filter first, inside the engine.** A user must never see a snippet, a file name, a repository name or
a count from a repository they cannot read.

- Shards carry only the repository id in their metadata (Zoekt's repository name field holds the id too), and
  **no permission and no project**, so a permission change, a rename or a move between projects never needs a re-index
  and can never be stale in the index.
- `repo:` and `project:` filters are resolved **in the main pod**, from its in-memory cache of project keys and
  repository slugs (kept current by `NOTIFY`), into repository ids, and intersected with the readable set. The search
  pods see only ids, so a moved or renamed repository matches its current project and name at once.
- For each query, the main pod takes the caller's **readable repository set** (`REPO_READ`, from project and
  repository grants, groups and the API key's repository scope) and passes it into the Zoekt query as a repository
  id filter (`query.RepoIDs`, a bitmap). Zoekt applies it while matching, **before ranking and before any limit**, so
  hidden repositories cannot crowd visible ones out of the top results or change "more results" and totals. Admins
  and callers who can read every repository send the set of all live repositories, so a deleted repository whose
  shards are still being removed never shows.
- The main pod checks every returned repository against the set again before answering, and against the
  **repository's live state in PostgreSQL at query time**: one primary-key query over the result's distinct
  repository ids (at most 1,000), `SELECT id FROM git_repositories WHERE id = ANY($1) AND state IN ('ready', 'archived')`.
  Anything outside the set, or no longer live, is dropped (and logged when outside the set). So a main pod that
  missed a `NOTIFY` cannot show a deleted repository during the rest of its 30 s cache TTL.
- Facets and counts (matches per repository, per language) are computed from the filtered results only.

**Database load.** Code search adds almost none:

- **PostgreSQL holds only the index state and the job queue:** one `git_search_index` row per repository and search
  set (last indexed commit per branch, status, error, size, timestamps, `wanted_at`), about 60,000 small rows at the
  target. Claiming a job is one indexed `UPDATE ... SKIP LOCKED`; a push adds one row update.
- **Results are never stored.** Each query is answered from the shards and filtered, then discarded.
- **Two small database reads per query:** the caller's readable repository set, cached per user on each main pod
  for `git.search.permissionCacheTTL` (30 s), and the primary-key check of the result's repositories above. The cache is dropped on the `iam` and Git permission
  `NOTIFY` topics, so a revocation applies to the next query, and the TTL bounds a missed notification. The set is a
  bitmap of repository ids (at most 60,000 bits, under 8 KiB).
- **A search-tier outage degrades only search.** Pushes, fetches, pull requests and the database are unaffected;
  search answers `503` with `Retry-After`, index jobs wait in their rows, and lost shards rebuild from Git.

**Query language.** Stashyard's own syntax, parsed in Go and translated into a Zoekt query, so names and errors are
Stashyard's (`repo:` means `KEY/slug`) and Zoekt's syntax can change underneath:

- terms are literal substrings by default; `/.../` or `regex:...` is a regular expression (RE2 syntax);
  `case:yes` makes the query case-sensitive (case-insensitive by default, unless a term has upper case letters, as
  in Zoekt);
- filters: `repo:`, `project:`, `file:` (a path regular expression), `lang:` (from file extension and content, by
  Zoekt's language detection), `branch:`, and `sym:` when ctags is on; any filter negated with `-` (`-file:test`);
  terms combined with spaces (AND), `or`, and parentheses;
- limits, each a `400` with the reason when passed: query text 1,000 bytes; a regular expression 500 bytes and at
  most 10,000 instructions once compiled (`regexp/syntax`), with nesting depth limited by Go's parser; at most 20
  terms.
- **Regular expressions need a trigram.** Zoekt narrows a search with the trigrams of its literal parts; an
  expression with no literal run of at least 3 characters (`/./`, `/[a-z]+/`, `/\w+\d/`) would scan every file of
  every readable repository. Such a query is refused with `400` ("add a literal of at least 3 characters, or a repo:
  or project: filter") unless it is narrowed by `repo:` or `project:` to at most `git.search.maxUnindexedRepos` (100)
  repositories.
- **Each search pod runs at most `git.search.maxConcurrent` (2 × CPUs) searches at once**; more wait up to 2 s for a
  place and then answer `503` with `Retry-After`, so one caller's broad queries cannot take the search tier.
- Each search runs at most `git.search.timeout` (10 s), with Zoekt's per-shard and total match limits set from
  the requested limit, and answers what it found with `"timedOut": true` when the time runs out. Default 100 files
  per page, at most 1,000 files and 5,000 line matches per query. `server.requestRate` and the MCP rate limit apply.

**API and portal.**

- `GET /api/v1/git/search?q=...&limit=...&cursor=...` answers the query as JSON, with the fields the MCP tool returns
  (below); the portal and the CLI use it.
- A global **Code search** page, with the query box, filter chips, results grouped by repository and file, each
  match with two lines of context and highlighted ranges, linking to the file at the indexed commit and line, and
  "more in this file" and paging.
- **Search in a repository**: the same query scoped to the repository on an indexed branch, answered from the index.
  On any other ref, or with "exact search" chosen, it runs `git grep` in the project pod (which may wake it).

**`git grep`** (the repository search above and the MCP `git_grep` tool) runs `git grep -E` (POSIX extended regular
expressions, [git grep](https://git-scm.com/docs/git-grep)) or `-F` for fixed strings, **never `-P`** (PCRE, an
optional build dependency whose matcher backtracks), with `-I` (skip binary files),
`--max-count`, at most `git.grep.maxMatches` (500) matches, and a 10 s time limit after which the process is killed.
Git's extended expressions come from the C library's `regcomp`, which accepts backreferences as an extension and then
backtracks, so patterns with a backreference (`\1` to `\9`) are refused with `400`, and patterns are limited to 500
bytes.

**MCP.** A `code_search` tool (`query`, optional `repo`, `project`, `branch`, `lang`, `file` filters, `limit` up to
100) returns ranked matches with the repository (`KEY/slug`), branch, indexed commit, path, line, the matched ranges
and context lines, plus `partial`, `timedOut` and the indexed-commit staleness flag. It needs `git:read` and returns
only readable repositories, by the rules above. `git_grep` stays for exact, live search of one repository at any ref.

**Bitbucket's search REST endpoint: not in version 1.** Community posts name `/rest/search/latest/search` as the
endpoint behind Bitbucket Data Center's code search, and some plugins and scripts call it. Atlassian does not
document it: it appears only in those posts, not in the 10.2 OpenAPI description or the REST reference, and Bitbucket's own code search
supports no regular expressions or wildcards
([search for code](https://confluence.atlassian.com/bitbucketserver/search-for-code-in-bitbucket-data-center-814204781.html)).
Copying an undocumented shape would mean copying a running instance's answers, which the subset's rule (golden files
from public docs) excludes. So version 1 does not serve it; Stashyard's own `/api/v1/git/search`, the portal and
MCP cover code search. If a client the owner needs depends on it, it can be added later as a thin translation onto
the same engine and permission filter, code results only ([open question 21](#open-questions)).

#### Other Git servers

The engines other Git servers use, from their own documentation:

| Server | Code search engine | Where it runs | Regular expressions |
| --- | --- | --- | --- |
| GitHub | Blackbird, its own engine written in Rust, built to succeed its earlier Elasticsearch-based code search ([technology](https://blog.github.com/engineering/architecture-optimization/the-technology-behind-githubs-new-code-search/), [history](https://blog.github.com/engineering/architecture-optimization/a-brief-history-of-code-search-at-github/)) | Dedicated search clusters (32 machines of 64 cores each, per the post) | Yes¹ |
| GitLab (Premium, Ultimate) | Exact code search on Zoekt, generally available since 19.5; separately, advanced search on Elasticsearch or OpenSearch, which Zoekt does not replace ([exact code search](https://docs.gitlab.com/user/search/exact_code_search/), [Zoekt](https://docs.gitlab.com/integration/zoekt/)) | Zoekt nodes, which can be separate servers, deployed with the Helm chart or the GitLab Operator | Yes, in exact code search |
| Bitbucket Data Center | OpenSearch: bundled OpenSearch replaced bundled Elasticsearch in 7.21, Elasticsearch support was removed in 9.0, and the bundled server in 10.0, so an external OpenSearch is required ([7.21 notes](https://confluence.atlassian.com/bitbucketserver/bitbucket-data-center-and-server-7-21-release-notes-1115129015.html), [administer code search](https://confluence.atlassian.com/bitbucketserver/administer-code-search-913477074.html)) | An external OpenSearch cluster | No, nor wildcards ([search for code](https://confluence.atlassian.com/bitbucketserver/search-for-code-in-bitbucket-data-center-814204781.html)) |
| Sourcegraph | Zoekt trigram index of every repository's default branch, served by Zoekt's index server and web server; unindexed search by its `searcher` service ([architecture](https://sourcegraph.com/docs/admin/architecture)) | Separate indexed-search services | Yes¹ |
| Gitea | Bleve (default) or Elasticsearch for code; Meilisearch only for issues. Without an indexer, `git grep` in one repository ([cheat sheet](https://docs.gitea.com/administration/config-cheat-sheet), [repository indexer](https://docs.gitea.com/administration/repo-indexer)) | In the server process (Bleve) or an external cluster | In the `git grep` fallback only |
| Forgejo | Bleve, Elasticsearch or Zoekt for code; Meilisearch only for issues. Without an indexer, `git grep` in one repository, with a regular-expression mode ([cheat sheet](https://forgejo.org/docs/latest/admin/config-cheat-sheet/), [code search](https://forgejo.org/docs/latest/user/code-search/)) | In the server process or an external service | In the `git grep` fallback |

¹ From their query syntax as commonly documented; not re-read for this record.

Stashyard follows GitLab and Sourcegraph: Zoekt on its own nodes, beside the Git servers, and `git grep` for one
repository. Gitea notes its Bleve index takes about six times the repository size, against Zoekt's three to three and
a half times the indexed text.

### Webhooks

- **Events.** Push and pull-request events are new event types in the existing system:
  - `git.refs.changed`;
  - `git.pr.opened`, `.updated`, `.rescoped`, `.reviewer.updated`, `.approved`, `.needs_work`, `.comment.added`,
    `.merged`, `.declined`, `.reopened` and `.deleted`.
- **Where they are queued.** In the same transaction as the change; for pushes, the `committed` hook transaction.
  `webhooks` gains a nullable `git_repository_id` (and `git_project_id`), and a webhook belongs to at most one of a
  package repository, a Git repository or a project.
- **Two payload styles.** Stashyard's payload shape and HMAC headers for webhooks created through `/api/v1`, and
  Bitbucket's event names, payloads and `X-Hub-Signature` for webhooks created through `/rest/`. Jenkins and other
  Bitbucket integrations then work unchanged.

### Backups

- **Storage-native snapshots, on Azure.** A `git.snapshot` job per project, on its schedule (default daily, keep 7),
  creates a `VolumeSnapshot` of the project's PVC from a main pod, with the chart's `VolumeSnapshotClass` for
  `file.csi.azure.com`, which snapshots the project's share. **Prerequisites**, which the cluster must have: the
  `snapshot.storage.k8s.io/v1` CustomResourceDefinitions, the external snapshot controller, and a
  `VolumeSnapshotClass` for `file.csi.azure.com`. Without them the snapshot job reports itself disabled, and the
  bundle exports remain. It **does not wake the project and takes no repository
  locks**: a snapshot is crash-consistent, like the state after a power cut. Git writes and fsyncs objects before the
  refs that name them (`core.fsync`, above) and moves every file into place by rename, so a snapshot holds at worst
  stale `.lock` files and unreferenced objects, which stale-lock recovery and maintenance clean up after a restore.
  Restoring a snapshot (a new PVC from the `VolumeSnapshot`, swapped in for the project's) restores the whole
  project, then runs `git fsck --connectivity-only` on each repository. **A single repository is restored from its
  bundles and pull-request export** (below), never by rolling back the project's volume.
- **On EFS there is no per-project snapshot.** The EFS CSI driver offers none, and AWS Backup backs up the whole
  file system, all projects together, on the operator's schedule; a backup is not taken at one instant, and AWS says
  files changed during it may be captured inconsistently. So **a whole-project restore on EFS restores each of its
  repositories from its bundle chain and pull-request export** ([answer 14](#owner-decisions)), at most a day old.
  An AWS Backup restore is the recovery for losing the file system itself.
- **Bundles and pull-request data.** A `git.export` job writes, under the repository lock only while it lists
  refs, and only for repositories pushed or changed since their last export:
  - **incremental bundles**, `git bundle create <file> --all --not <tips of the last export>`, holding only what
    changed, on top of a full `git bundle create --all` that starts each chain;
  - a JSON export of the repository's pull requests, participants, comments, tasks, build statuses, branch
    restrictions and settings, when any of them changed.

  **Incremental exports run daily and a full bundle weekly** (decided, [answer 14](#owner-decisions)), skipping
  repositories with no change, and four weekly chains are kept (`git.export.incremental`, `git.export.full`). A
  single-repository restore therefore loses at most one day; a whole-project restore uses the storage snapshots
  above. Exports run in the project pod; due exports run before the
  controller puts a project to sleep, and an idle project has nothing new to export, so they rarely wake one. Both go
  into a `generic` artifact repository (`git.export.repository`), at
  `<KEY>/<slug>/<UTC time>/{full.bundle|incremental.bundle,prs.json}`, with retention by the existing cleanup rules,
  which keep a chain whole. A restore command, `stashyard admin git restore`, creates a repository from a full
  bundle, its incrementals in order and the latest JSON, in its project's volume or another project's. This is the
  single-repository restore. The test plan restores one in CI.

### Data model

Migrations start at **0024**; 0023 is taken by the pending artifacts index change. Each `ALTER` of an existing table
sets `lock_timeout = '10s'`, as 0015 to 0023 do. A sketch, without every index:

```sql
-- 0024_git_core
ALTER TABLE users ADD COLUMN bot boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT users_bot_service CHECK (NOT bot OR kind = 'service');

CREATE TABLE git_projects (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key text NOT NULL UNIQUE CHECK (key ~ '^[A-Z][A-Z0-9_]{0,127}$'),
    name text NOT NULL, description text NOT NULL DEFAULT '',
    anonymous_read boolean NOT NULL DEFAULT false,
    settings jsonb NOT NULL DEFAULT '{}',            -- defaults for new repositories
    quota_bytes bigint,                              -- per-project quota; NULL = the provisioned size or none
    used_bytes bigint NOT NULL DEFAULT 0,            -- sum of the repositories' size_bytes
    min_replicas int NOT NULL DEFAULT 0 CHECK (min_replicas BETWEEN 0 AND 16),  -- pinned warm when > 0
    idle_timeout interval,                           -- NULL = git.project.idleTimeout
    last_active_at timestamptz, wake_requested_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE git_repositories (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint NOT NULL REFERENCES git_projects (id) ON DELETE RESTRICT,
    slug text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9._-]{0,127}$'),
    name text NOT NULL, description text NOT NULL DEFAULT '',
    state text NOT NULL CHECK (state IN ('provisioning', 'ready', 'failed', 'deleting', 'deleted', 'archived')),
    state_message text NOT NULL DEFAULT '',
    default_branch text NOT NULL DEFAULT 'main',
    anonymous_read boolean NOT NULL DEFAULT false,
    settings jsonb NOT NULL DEFAULT '{}',            -- merge strategies, checks, protection overrides
    size_bytes bigint NOT NULL DEFAULT 0,            -- for display and the project's used_bytes
    next_pr_number bigint NOT NULL DEFAULT 1,
    pushes_since_maintenance int NOT NULL DEFAULT 0, last_pushed_at timestamptz,
    last_maintained_at timestamptz, last_exported_at timestamptz,   -- skip repositories with nothing new
    deleted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, slug)
);
CREATE TABLE git_shares (                            -- one volume (PVC) per project, created with its first repository
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint UNIQUE REFERENCES git_projects (id) ON DELETE SET NULL,  -- NULL while retained after delete
    retain_until timestamptz,                        -- set when the project is deleted (projectRetention)
    storage_class text NOT NULL,                     -- the class placement chose
    driver text NOT NULL CHECK (driver IN ('file.csi.azure.com', 'efs.csi.aws.com')),
    pvc_name text NOT NULL UNIQUE,                   -- stashyard-git-p<project-id>, in the release namespace
    volume_name text,                                -- the bound PV's name, as read from the PVC (Retain cleanup list)
    provisioned_bytes bigint, last_error text NOT NULL DEFAULT '',
    state text NOT NULL CHECK (state IN ('provisioning', 'ready', 'failed', 'retained', 'deleting', 'released')),
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE git_lock_leases (                       -- one per locked operation in progress (stale-lock recovery)
    repository_id bigint PRIMARY KEY REFERENCES git_repositories (id) ON DELETE CASCADE,
    holder_pod text NOT NULL, pod_uid uuid NOT NULL, operation text NOT NULL,
    acquired_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL                  -- now() + 30 s, renewed every 5 s on the lock connection
);
CREATE TABLE git_quota_reservations (                -- packs being received (see Quota); one row per push
    push_id uuid PRIMARY KEY,
    project_id bigint NOT NULL REFERENCES git_projects (id) ON DELETE CASCADE,
    pod_uid uuid NOT NULL, bytes bigint NOT NULL CHECK (bytes >= 0),
    expires_at timestamptz NOT NULL                  -- ignored and deleted once passed
);
CREATE INDEX git_quota_reservations_project ON git_quota_reservations (project_id, expires_at);
CREATE TABLE git_permissions (                       -- project and repository grants, Bitbucket levels
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint REFERENCES git_projects (id) ON DELETE CASCADE,
    repository_id bigint REFERENCES git_repositories (id) ON DELETE CASCADE,
    user_id bigint REFERENCES users (id) ON DELETE CASCADE,
    group_id bigint REFERENCES groups (id) ON DELETE CASCADE,
    level text NOT NULL CHECK (level IN ('PROJECT_READ', 'PROJECT_WRITE', 'PROJECT_ADMIN',
                                         'REPO_READ', 'REPO_WRITE', 'REPO_ADMIN', 'PROJECT_CREATE')),
    CHECK ((user_id IS NULL) <> (group_id IS NULL)),
    CHECK (CASE WHEN level = 'PROJECT_CREATE' THEN project_id IS NULL AND repository_id IS NULL
                WHEN level LIKE 'PROJECT_%' THEN project_id IS NOT NULL AND repository_id IS NULL
                ELSE repository_id IS NOT NULL AND project_id IS NULL END)
);
-- One grant per principal and object: granting again replaces the level (Bitbucket's PUT semantics).
CREATE UNIQUE INDEX git_permissions_unique ON git_permissions (
    COALESCE(project_id, 0), COALESCE(repository_id, 0), COALESCE(user_id, 0), COALESCE(group_id, 0),
    (level = 'PROJECT_CREATE'));
-- oauth_clients and oauth_tokens ship in phase 1's migration (MCP), before 0024
CREATE TABLE oauth_clients (                         -- pre-registered and cached metadata-document clients
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    client_id text NOT NULL UNIQUE,                  -- a generated id, or the metadata document's HTTPS URL
    kind text NOT NULL CHECK (kind IN ('registered', 'metadata_document')),
    name text NOT NULL, redirect_uris text[] NOT NULL, secret_hash bytea,   -- confidential registered clients only
    metadata jsonb NOT NULL DEFAULT '{}', fetched_at timestamptz, disabled boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE oauth_tokens (                          -- MCP access and refresh tokens, stored hashed
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_hash bytea NOT NULL UNIQUE, kind text NOT NULL CHECK (kind IN ('access', 'refresh')),
    family uuid NOT NULL,                            -- refresh rotation; reuse revokes the family
    client_id bigint NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    user_id bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    resource text NOT NULL, scopes text[] NOT NULL,  -- RFC 8707 resource: the canonical /mcp URI
    expires_at timestamptz NOT NULL, revoked_at timestamptz, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX oauth_tokens_family ON oauth_tokens (family);
CREATE TABLE ssh_keys (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    label text NOT NULL DEFAULT '', public_key text NOT NULL,
    fingerprint text NOT NULL UNIQUE,                -- SHA256:...; one key identifies exactly one principal
    created_at timestamptz NOT NULL DEFAULT now(), last_used_at timestamptz
);
CREATE TABLE ssh_host_keys (algorithm text PRIMARY KEY, public_key text NOT NULL,
    private_key text NOT NULL,                       -- sealed with the secret box
    created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE git_ref_changes (                       -- push log, activity and reconciliation
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL REFERENCES git_repositories (id) ON DELETE CASCADE,
    ref text NOT NULL, old_oid text NOT NULL, new_oid text NOT NULL, forced boolean NOT NULL,
    actor_id bigint REFERENCES users (id) ON DELETE SET NULL, via text NOT NULL,  -- https, ssh, api, merge
    reconciled boolean NOT NULL DEFAULT false, at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE webhooks ADD COLUMN git_project_id bigint REFERENCES git_projects (id) ON DELETE CASCADE,
                     ADD COLUMN git_repository_id bigint REFERENCES git_repositories (id) ON DELETE CASCADE,
                     ADD COLUMN style text NOT NULL DEFAULT 'stashyard' CHECK (style IN ('stashyard', 'bitbucket'));

-- 0025_git_pull_requests
CREATE TABLE pull_requests (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL REFERENCES git_repositories (id) ON DELETE CASCADE,
    number bigint NOT NULL, version int NOT NULL DEFAULT 0,
    title text NOT NULL CHECK (length(title) <= 255), description text NOT NULL DEFAULT '',
    author_id bigint NOT NULL REFERENCES users (id),
    state text NOT NULL CHECK (state IN ('OPEN', 'MERGED', 'DECLINED')), draft boolean NOT NULL DEFAULT false,
    from_ref text NOT NULL, from_oid text NOT NULL, to_ref text NOT NULL, to_oid text NOT NULL,
    merge_oid text, merge_strategy text, closed_by bigint REFERENCES users (id),
    created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL, closed_at timestamptz,
    UNIQUE (repository_id, number)
);
CREATE UNIQUE INDEX pull_requests_one_open ON pull_requests (repository_id, from_ref, to_ref) WHERE state = 'OPEN';
CREATE TABLE pull_request_participants (
    pull_request_id bigint NOT NULL REFERENCES pull_requests (id) ON DELETE CASCADE,
    user_id bigint NOT NULL REFERENCES users (id),
    role text NOT NULL CHECK (role IN ('AUTHOR', 'REVIEWER', 'PARTICIPANT')),
    status text NOT NULL DEFAULT 'UNAPPROVED' CHECK (status IN ('UNAPPROVED', 'APPROVED', 'NEEDS_WORK')),
    reviewed_oid text, updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (pull_request_id, user_id)
);
CREATE TABLE pull_request_comments (                 -- comments, replies and tasks (severity BLOCKER)
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pull_request_id bigint NOT NULL REFERENCES pull_requests (id) ON DELETE CASCADE,
    parent_id bigint REFERENCES pull_request_comments (id) ON DELETE CASCADE,
    author_id bigint NOT NULL REFERENCES users (id), text text NOT NULL CHECK (length(text) <= 32768),
    severity text NOT NULL DEFAULT 'NORMAL' CHECK (severity IN ('NORMAL', 'BLOCKER')),
    task_state text CHECK (task_state IN ('OPEN', 'RESOLVED')),      -- tasks only: BLOCKER comments
    published boolean NOT NULL DEFAULT true,         -- false while part of the author's unsubmitted draft review
    CHECK ((severity = 'BLOCKER') = (task_state IS NOT NULL)),
    anchor jsonb,                                    -- path, srcPath, line, lineType, fileType, fromHash, toHash, diffType
    thread_resolved boolean NOT NULL DEFAULT false, version int NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL, deleted_at timestamptz
);
CREATE TABLE pull_request_activities (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pull_request_id bigint NOT NULL REFERENCES pull_requests (id) ON DELETE CASCADE,
    action text NOT NULL,                            -- OPENED, UPDATED, RESCOPED, COMMENTED, APPROVED, REVIEWED, ...
    actor_id bigint REFERENCES users (id), data jsonb NOT NULL DEFAULT '{}', at timestamptz NOT NULL
);

-- 0026_git_checks_and_rules
CREATE TABLE build_statuses (
    repository_id bigint NOT NULL REFERENCES git_repositories (id) ON DELETE CASCADE,
    commit_oid text NOT NULL, key text NOT NULL CHECK (length(key) <= 255),
    state text NOT NULL CHECK (state IN ('SUCCESSFUL', 'FAILED', 'INPROGRESS', 'CANCELLED', 'UNKNOWN')),
    name text NOT NULL DEFAULT '', url text NOT NULL, description text NOT NULL DEFAULT '',
    ref text, build_number text, duration_ms bigint, test_results jsonb,
    created_by bigint REFERENCES users (id), created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL,
    PRIMARY KEY (repository_id, commit_oid, key)
);
CREATE TABLE git_branch_restrictions (               -- admin-set; rules.yaml adds to them at evaluation time
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint REFERENCES git_projects (id) ON DELETE CASCADE,
    repository_id bigint REFERENCES git_repositories (id) ON DELETE CASCADE,
    type text NOT NULL CHECK (type IN ('read-only', 'no-deletes', 'fast-forward-only', 'pull-request-only')),
    matcher_type text NOT NULL CHECK (matcher_type IN ('BRANCH', 'PATTERN', 'MODEL_BRANCH')), matcher text NOT NULL,
    exempt_users bigint[] NOT NULL DEFAULT '{}', exempt_groups bigint[] NOT NULL DEFAULT '{}'
);
CREATE TABLE git_default_reviewer_conditions (...);  -- Bitbucket's conditions: source and target matchers,
CREATE TABLE git_required_build_conditions (...);    -- reviewers, required approvals; build keys per ref matcher
CREATE TABLE git_rules_cache (repository_id bigint, blob_oid text, parsed jsonb, errors jsonb,
    PRIMARY KEY (repository_id, blob_oid));

-- 0028_git_search
ALTER TABLE git_repositories ADD COLUMN search_branches text[] NOT NULL DEFAULT '{}';   -- patterns, e.g. release/*
ALTER TABLE git_projects ADD COLUMN search_branches text[] NOT NULL DEFAULT '{}';       -- default for its repos
CREATE TABLE git_search_index (                       -- index state and job queue; the index itself is on search PVCs
    search_set smallint NOT NULL,
    repository_id bigint NOT NULL REFERENCES git_repositories (id) ON DELETE CASCADE,
    state text NOT NULL CHECK (state IN ('pending', 'ok', 'error', 'too_large', 'excluded', 'purging')),
    indexed jsonb NOT NULL DEFAULT '{}',              -- branch -> indexed commit
    wanted_at timestamptz,                            -- set by a push; NULL when up to date
    lease_owner text, lease_until timestamptz,
    attempts int NOT NULL DEFAULT 0, error text, shard_bytes bigint,
    indexed_at timestamptz,
    PRIMARY KEY (search_set, repository_id)
);
CREATE INDEX git_search_index_due ON git_search_index (search_set, wanted_at) WHERE wanted_at IS NOT NULL;

-- 0027_git_import
CREATE TABLE git_import_runs (id, source_url, started_by, state, options jsonb, cursor jsonb, report jsonb, ...);
CREATE TABLE git_import_map (run_id, kind, source_id text, target_id bigint, PRIMARY KEY (run_id, kind, source_id));
```

- **Git is the truth for refs and objects.** Pull requests, reviews, comments, statuses and settings live only in
  PostgreSQL. The bundle export above is what makes them restorable together.
- **Rows that point at users** (authors, actors, participants) never cascade on user deletion. Users are disabled,
  not deleted, once they have Git history, and the API refuses to delete them.

### The Bitbucket DC importer

`stashyard admin git import bitbucket --url https://bitbucket.example.org --token <admin HTTP access token>
[--project KEY ...] [--dry-run]`, also in the portal. Runs are jobs (`git_import_runs`), resumable from their
cursor, one repository at a time per worker, with `git.import.concurrency` (default 2) workers. Calls follow
Bitbucket's paging until `isLastPage`.

It imports users and groups (matched onto Stashyard's, with disabled placeholders for the rest), projects,
repositories with their settings, restrictions and webhooks, Git content with every pull-request ref, pull requests
with their activity, build statuses, SSH keys, and `devsensei.yaml` as a proposed `rules.yaml`. It runs on main pods,
fetching Git content with Stashyard's own Go client; project pods never reach Bitbucket. Runs can be repeated for a
cutover, and each writes a report. The steps, the key rules, the source-safety rules and the cutover are in
[Appendix D](#appendix-d-the-bitbucket-dc-importer).

### Configuration

```yaml
git:
  enabled: false                 # STASHYARD_GIT_ENABLED
  storage:
    # The chart renders one StorageClass per account or file system (Immediate binding, volume expansion, the
    # mount options below); Stashyard needs no cloud rights for these.
    azure:
      billing: provisionedV2     # or provisionedV1; sets skuName and maxProjects per class
      accounts: []               # pre-created SSD FileStorage accounts: {name, resourceGroup, maxProjects}
      defaults: {storageGiB: 32, iops: 3000, throughputMiBps: 100}
      mountOptions: [nfsvers=4.1, hard, lookupcache=positive, nconnect=4]
    efs:
      fileSystems: []            # pre-created file systems: {id, maxProjects: 1000}
      mountOptions: [tls, nfsvers=4.1, hard, lookupcache=positive]   # EFS does not support nconnect
    classes: []                  # or the operator's own StorageClasses: {name, maxProjects}; checked at install
    reclaimPolicy: Delete        # or Retain: released volumes are listed for an administrator
    projectRetention: 720h       # a deleted project's PVC is kept this long
  project:                       # per-project Git pods (Kubernetes 1.30 or later)
    idleTimeout: 2h              # scale to zero after this long without a request
    wakeTimeout: 50s             # below the common 60 s proxy timeout
    maxStarting: 10              # pod starts at a time (wakes, prewarm, rollouts)
    rolloutBatch: 10             # awake projects upgraded at a time
    drainTimeout: 600s           # terminationGracePeriodSeconds of project and main pods
    maxReplicas: 4
    maxAwake: 200                # at most this many projects running at once (the target)
    prewarm: ""                  # cron; wakes recently active projects, e.g. "30 7 * * 1-5"
    resources: {requests: {cpu: 250m, memory: 512Mi}}
    hpa: {targetCPUUtilization: 400, scaleUpWindow: 3m, scaleDownWindow: 5m}
    db: {maxConns: 4}            # through PgBouncer, transaction mode, pgx QueryExecModeExec
    lockPool: {maxConns: 2, idleTimeout: 10s}   # through PgBouncer, session mode
  pgbouncer:                     # shipped by the Helm chart for project pods (1.21 or later)
    replicas: 2
    transactionPoolSize: 20      # default_pool_size per replica, database stashyard
    lockPoolMax: 60              # max_db_connections per replica, database stashyard_locks (session mode)
    maxClientConn: 5000
    maxPreparedStatements: 200
  ssh: {port: 7999, proxyProtocol: false, maxSessions: 500}
  lockTimeout: 30s
  maxConcurrentPacks: 0          # 0 = 2 x CPUs
  maxPushSize: 5GiB
  maxPushDuration: 1h            # quota reservations expire after this
  maxObjectSize: 100MiB
  diff: {maxLines: 10000, maxFiles: 1000}
  maintenance: {window: "", packGrace: 1h, maxConcurrent: 20}   # at most half the lock pool
  export: {repository: "", incremental: daily, full: weekly, keepChains: 4}
  import: {concurrency: 2, rate: 10, egressCIDRs: []}   # main-pod egress to the Bitbucket source
  deleteGrace: 168h
  bitbucket: {version: "10.2.11"}  # reported by application-properties; the current LTS
  grep: {maxMatches: 500, timeout: 10s, maxPatternLength: 500}   # git grep -E or -F, never -P
  search:                        # cross-repository code search (Zoekt), Kubernetes only like the rest of Git
    enabled: true                # with git.enabled
    sets: 1                      # complete copies of the index; 2 recommended for production
    replicas: 3                  # search pods per set; repositories are partitioned across them
    storageClass: ""             # ReadWriteOnce block storage (Azure Disk, EBS gp3), never the Git shares
    storageSize: 400Gi           # per pod; 3.5 x indexed text / replicas, plus 20 %
    resources: {requests: {cpu: "2", memory: 8Gi}}
    workers: 2                   # index jobs at a time per pod
    debounce: 30s
    rebuildWakes: 4              # sleeping projects woken at a time for rebuilds (background wakes)
    maxBranches: 8               # indexed branches per repository: the default one plus search_branches matches
    maxFileSize: 1MiB
    maxRepoSize: 2GiB            # indexable text; larger repositories are skipped (too_large)
    ctags: false                 # symbol search (sym:) with universal-ctags
    timeout: 10s                 # per query
    maxConcurrent: 0             # searches at once per search pod (0: 2 x CPUs); more wait 2 s, then 503
    maxUnindexedRepos: 100       # regexes with no 3-character literal need repo:/project: narrowing to at most this
    maxResults: {files: 1000, matches: 5000}
    permissionCacheTTL: 30s      # readable-repository set per user, also dropped on permission NOTIFY
mcp:
  enabled: false                 # STASHYARD_MCP_ENABLED
  rate: {perSecond: 20, burst: 40}
  apiKeys: all                   # all | service: whose sy_ keys /mcp accepts
  oauth:
    enabled: true                # authorization server for /mcp; sign-in through the configured SSO
    accessTokenTTL: 1h
    refreshTokenTTL: 720h
    allowedClientHosts: []       # metadata-document client hosts; empty = any public host
```

## Rollout

One phase at a time, each as one or a few PRs in this order. The feature gates stay off by default until phase 10.
Sizes: S is under 1,500 changed lines, M is under 4,000, L is under 8,000, and XL is larger and split into PRs.

1. **MCP for packages and images (M).** It needs nothing from Git, so it ships value first.
   - Scope: `/mcp` with the Go SDK in stateless mode, bearer API keys, the OAuth authorization server and protected
     resource metadata, origin protection, the rate limit, and the package, image, vulnerability and build tools.
   - Tests:
     - a table test per tool for permissions (anonymous, read-only key, scoped key, path-limited grant), with hidden
       repositories invisible in lists, counts and errors;
     - golden `outputSchema`s;
     - the Go SDK client, FastMCP and MCP Inspector in CI against both compose nodes, with an API key and through
       the OAuth flow against Dex (audience, PKCE, `iss`, refresh rotation, step-up, a metadata-document client, and
       a registration attempt refused), `scopes_supported` listing every scope while the challenge carries the
       minimal set, and a person's API key accepted, then refused under `mcp.apiKeys: service`;
     - a mutation check on each permission filter.
2. **Git foundations on PVCs (XL, split into 2a storage and 2b serving).**
   - 2a scope: the data model (0024), projects, repositories and permissions in `/api/v1` and the portal, dynamic
     project PVCs with placement across StorageClasses and the project pods' mount check, the controller with project Deployments, Services and HPAs, routing and waking
     with its rate limit, scale to zero, draining, garbage collection, the Helm RBAC, admission policy,
     NetworkPolicy and PgBouncer, and the reconcile jobs.
   - 2b scope: git built in the image and the base-image change, smart HTTP, the hooks, the per-repository lock,
     stale-lock recovery, maintenance, quotas, and `git_ref_changes` with push webhooks.
   - Tests:
     - kind in CI with an in-cluster NFS server and `nfs.csi.k8s.io`, allowed only in test builds (the
       `gitstore_testdrivers` build tag), because release builds refuse it;
     - in a release build, a project whose PVC was bound by `nfs.csi.k8s.io` refused, a project pod whose mount is
       `soft` or lacks `lookupcache=pos` staying unready with the reason shown, a PVC left `Pending` (a
       `WaitForFirstConsumer` class) failing the job after 10 minutes, and Kubernetes below 1.30 refused;
     - the chart's StorageClasses rendered from its values (one per account or file system, Immediate binding, volume
       expansion, the mount options), and an operator's class without them failing the install;
     - the main pods' ServiceAccount having no cluster-scoped right (a `kubectl auth can-i --list` check);
     - the admission policy refusing, for the main pods' ServiceAccount, a PVC with `spec.volumeName` set, a PVC of a
       class outside the allowlist or not `ReadWriteMany`, and Deployments with another image, a mounted token, a
       `hostPath` or inline volume or another ServiceAccount, while the controller's own objects pass;
     - placement: projects filling one class move to the next, and a full set of classes refusing a new project;
     - project deletion: the PVC kept for the retention, then purged and deleted; with `Retain`, the released volume
       listed;
     - two repositories in one project on one volume: concurrent pushes to both proceed in parallel; the project quota
       refuses a push that would cross it, including two concurrent pushes that only together would;
     - the first repository of a project waiting for its volume, and the second created at once;
     - deleting the last repository keeping the volume, and deleting the project removing it after the retention;
     - a repository moved between projects while pushes run, by bundles through a main pod with the NetworkPolicy
       enforced: no push lost, refs and `git fsck` equal;
     - a pod killed after reserving quota: the reservation expires and is deleted, and the quota is free again;
     - clone, push, force-push refusal on `main`, and concurrent pushes to one repository from two replicas (one wins,
       the other is refused or retried, nothing is lost);
     - a project pod killed during a push (no corruption, the stale lock recovered after the lease expires);
     - the lock connection dropped (a PgBouncer replica killed) while Git is mid-update: the Git process is killed
       within 10 s, its `.lock` file stays until the lease expires, a second pod's push waits for the expiry and then
       removes it, and every ref matches either the old or the new value, with `git fsck` clean;
     - maintenance during clones on another replica (no `ESTALE` failures), and `git fsck` clean after every test;
     - a project woken by a clone, an SSH push and a REST diff while at zero replicas, each answered after the cold
       start, and the cold start measured; a wake that passes `wakeTimeout` answering `503`;
     - a project scaled to zero after its idle time, kept warm by `min_replicas`, and scaled out by the HPA under
       load, with pushes from two replicas serialized by the lock;
     - an upgrade rolling project Deployments in batches while clones run, with no failed request, and a long clone
       finishing within `drainTimeout`;
     - a prewarm of 200 projects starting at most `maxStarting` pods at a time;
     - one clone not scaling a project out, and sustained concurrent fetches doing so;
     - orphaned Deployments, Services and HPAs removed by the controller;
     - a volume that fails to mount (`503` after the wake timeout) and a hung NFS server (the pod unready, fast
       failures);
     - the Restricted Pod Security Standard enforced on the namespace, with every pod admitted;
     - every project-pod test run through the chart's PgBouncer, with a push holding its lock across a PgBouncer
       replica restart (the lock released, fencing refusing the stale holder);
     - the sizing load: 200 projects, 60,000 repositories and 10 million pull-request rows, with query plans checked;
     - quota refusal;
     - the performance budget measured and recorded;
     - an `ls -l` of the image proving no shell.
3. **SSH (M).** The server, host keys, user keys, the PROXY protocol, and the Helm Service.
   - Tests: OpenSSH clients clone and push through both main pods and see one host key, including to a sleeping
     project; key types refused (RSA below
     `git.ssh.minRSABits`, `ssh-rsa` signatures), and 2048-bit RSA accepted with `rsa-sha2-256`; `exec` requests other than git refused; a disabled user's key refused at once; graceful drain.
4. **Azure Files and EFS providers, and backups (L).** Both cloud providers, snapshots, bundle exports, and
   `admin git restore`.
   - Tests:
     - `test/live` jobs gated on credentials, like `internal/azuretest`, on AKS and EKS with the chart's
       StorageClasses: a project's PVC provisioned, grown, snapshotted (Azure) and deleted, with Stashyard's own
       identity holding no storage rights and the drivers holding exactly the documented ones;
     - Azure: a share per PVC in the class's pre-created account, writable as uid 65532 through `fsGroup` and
       `mountPermissions`, mounted with `nconnect` and encryption in transit; placement across two accounts, and an
       account full by IOPS (provisioned v2) refusing a new share with the driver's message shown;
     - EFS: an access point per PVC under `basePath`, owned by its id from the range with mode `700`, mounted from
       pods in two zones and writable by project pods running as 65532;
       one project's pod unable to reach another project's directory; a PVC deleted with the project leaving no access
       point and, after the purge, an empty directory;
     - EFS: a whole project restored from its repositories' bundles, and `git fsck` clean;
     - EFS: a mount of the file system without an access point (a static PV and an inline CSI volume in another
       namespace) refused by the file system policy; two projects' access points getting distinct ids from the
       range, and one project's files not writable through the other's identity;
     - a PVC naming a Stashyard class in another namespace refused by the cluster-wide policy;
     - placement: a class whose account the test fills by hand marked full after the driver's refusal, and the
       project placed in the next class;
     - Azure snapshots refused cleanly, and reported, on a cluster without the snapshot CRDs;
     - a CSI driver node pod killed and restarted while clones run over TLS mounts (EFS and AZNFS), and how long the
       mounts stall recorded;
     - a reconcile test with an orphan PVC;
     - in CI with PVCs: a bundle exported and restored as a single repository, without touching the rest of its
       project, and the restored repository's refs and pull requests compared;
     - an Azure project snapshot taken while pushes run to two of its repositories, and restored, with `git fsck`
       clean.
5. **Pull requests (XL, split into 5a API and 5b portal).**
   - Scope: the model (0025, 0026), PR refs, rescoping, reviews, comments and tasks, build statuses, merge checks,
     the four strategies, branch protection, bots, pull-request webhooks, audit, and the portal's pull-request pages
     and diff view.
   - Tests:
     - each merge strategy against Git's own result;
     - a conflict reported;
     - stale `version` gives `409`;
     - approvals reset on push;
     - every check vetoing alone;
     - a bot unable to approve its own pull request;
     - the human-approval rule;
     - a merge racing a push through another replica (the lock serializes; the expected old value refuses a stale
       update);
     - Playwright tests of the portal pages.
6. **Rules file (M).** `.stashyard/rules.yaml`, code owners, default reviewers, custom checks, the schema, and the
   `devsensei.yaml` converter.
   - Tests:
     - the parser fuzzed (`FuzzRules`), as AQL is;
     - rules read from the target branch, not the source;
     - an invalid file blocks merges with its errors;
     - `rules.yaml` cannot weaken an admin check;
     - converter golden tests built from the documented DevSensei examples, with reports for unmapped keys.
7. **Bitbucket REST subset (L).** Everything under [The Bitbucket DC REST API subset](#the-bitbucket-dc-rest-api-subset),
   behind the gate.
   - Tests: contract tests for every endpoint and error; `atlassian-python-api`, `go-bitbucket-v1` and Renovate in CI;
     the Jenkins Branch Source plugin in `test/live`; the leak matrix (hidden project and repository give byte-identical
     `404`s).
8. **MCP for Git (M).** The Git and pull-request tools, on the services phases 2 to 7 built.
   - Tests: the same permission matrix as phase 1; branch protection and the lock apply to `git_commit_files` and
     `pr_merge`; the scripted agent run across both main pods.
9. **Code search (L).** The search pods and their StatefulSet, PVCs and NetworkPolicy in the chart, Zoekt indexing
   after pushes, rebuilds as background wakes, `git_search_index`, the query language, the permission filter and its
   cache, `/api/v1/git/search`, the portal pages, the MCP `code_search` tool, and `git grep -E` hardening for the
   per-repository search and `git_grep`.
   - Tests:
     - **permission leaks**, as a table over principals (anonymous, a user without access, a user with one repository,
       a project reader, a read-only key scoped to one repository, an admin): a repository each can and cannot read,
       each holding a unique token; searching the token, a regular expression matching it, its file name and its
       repository name never returns a snippet, path, repository, count, facet or "more results" from an unreadable
       repository, in the API, the portal and MCP;
     - **filter before limit:** 2,000 matches in a hidden repository ranked above one match in a visible repository
       still return the visible match, with totals counting only visible results;
     - revocation: a grant removed, and the next query (after the `NOTIFY`, and with the `NOTIFY` dropped, after the
       TTL) no longer shows the repository; a repository moved into a project the caller cannot read, likewise;
     - deletion: a deleted repository absent from the very next query, for admins too, and its shards gone from every
       set within seconds; "purge now" removing them and keeping them out; a force-push dropping content only the old
       tip reached; a repository moved or renamed matching its new `project:` and `repo:` at once;
     - a mutation check on the filter (removing it fails the leak tests);
     - indexing: a push searchable within the debounce plus a minute; a push to a non-indexed branch not indexed; a
       `search_branches` pattern adding a branch; a deleted repository's shards removed; a too-large repository and
       binary files skipped and reported;
     - **no wake:** pushes to many projects indexed with no project woken by indexing; a sleeping project not woken
       by a search; a full rebuild waking at most `rebuildWakes` projects at a time, each back asleep after its jobs;
     - ReDoS and limits: pathological regular expressions (nested quantifiers, large counted repetitions) answered
       within the time limit or refused by the size limits; expressions without a 3-character literal refused unless
       narrowed to 100 repositories; searches past `maxConcurrent` on a pod answering `503` after the wait; `git grep` refusing `-P` and backreferences, and killed
       at 10 s;
     - outage: search pods deleted while pushes, fetches and pull requests run unaffected, search answering `503`;
       a lost PVC rebuilt from Git; with two sets, queries failing over to the other set; with one, `partial`
       answers;
     - the sizing load: the 60,000-repository fixture indexed, the shard-to-text ratio and query latency (p50, p95)
       recorded, and PostgreSQL's load during indexing and searching measured;
     - golden query-language tests and a fuzzed parser (`FuzzSearchQuery`); Playwright tests of the pages.
10. **Bitbucket importer, and the gates on (L).** The importer and its report, then `git.enabled` and `mcp.enabled`
   documented as ready.
   - Tests:
     - the Go smart-HTTP fetch against stock `git` serving a fixture repository: a first import and a re-run with a
       thin pack, both with `git fsck` clean;
     - a fixture Bitbucket API served by a Go test server, built from the same OpenAPI shapes with placeholder data:
       paging, archived repositories, placeholder users, a re-run importing only changes, an empty project getting
       no volume, and a project's volume grown to fit its repositories;
     - a `devsensei.yaml` pull request opened by the importer;
     - commit ids and build statuses preserved, and comments on commits that Bitbucket no longer holds reported;
     - access keys shared across repositories, and a key that is also a user key, imported as described;
     - redirects off the source host refused, and `429` with `Retry-After` honoured;
     - a manual run against a Bitbucket DC evaluation instance before the release, with only the report kept, no
       captured data.

## Consequences

- Stashyard becomes a Git host, on Kubernetes only. Its one image gains a git binary and glibc. Its install gains a
  controller with namespaced RBAC only, per-project Deployments and PVCs, a second load-balancer port, and
  StorageClasses for the operator's pre-created storage accounts or EFS file systems. Stashyard needs no cloud rights
  for Git storage and nothing in it is privileged; the CSI drivers provision with their own identities.
  Installs that do not enable Git keep none of that, and VM and Docker installs cannot enable it.
- Repository traffic goes through two hops, a main pod and a project pod, and a project that has slept answers its
  first request after a cold start of 10 to 30 s. Upgrades drain long Git streams on both tiers.
- Every project with a repository has its own volume, which is the owner's aim (decision 1 as changed). On Azure it
  is a separate share with its own bill, hard quota and snapshots; the Azure minimum cost and the number of storage
  accounts grow with the number of projects. On EFS it is an access point: its own directory, but one bill, one
  backup and one set of mount targets for the whole file system, a soft quota, and per-project cost from Stashyard's
  usage report. Repositories inside a project share their volume.
- Restoring one repository means its bundle and pull-request export, not a storage snapshot, which covers its whole
  project. The daily incremental bundle export is therefore the recovery point for a single repository: at most one
  day is lost.
- Moving a repository between projects copies its data between volumes, which takes time in proportion to its size.
- Correctness rests on three layers:
  - NFSv4.1's atomic create and rename, with `hard` mounts and `lookupcache=positive` from the StorageClass, checked
    by every project pod;
  - Git's lockfiles and expected old values;
  - the PostgreSQL lock with fencing.

  No single layer has to be perfect, but each must be tested on each provider.
- Two API styles exist for Git, as for artifacts: `/api/v1` and Bitbucket's `/rest/`, both on one service layer.
- AI clients get one MCP endpoint for everything Stashyard holds, with the same keys and permissions as people.
- Code search adds a third tier, the search pods, with their own block volumes holding an index about 3 to 3.5
  times the indexed text. Indexing follows pushes and never wakes a project; only rebuilds do, a few at a time. PostgreSQL
  gains one small row per repository, and each search adds a cached permission query per user and one
  primary-key check of its results.

## Risks

- **Cost of one share per project on Azure (decision 1).** Every share is billed at its minimum, 32 GiB, 3,000 IOPS
  and 100 MiB/s on provisioned v2 or 100 GiB on provisioned v1, once per project that holds a repository: 200 small
  projects cost 200 minimums. The docs will give a cost example.
- **Azure storage accounts are the operator's.** Neither Stashyard nor the driver (with `storageAccount` set) creates
  them, so new projects fail with "no storage class has room" once the listed accounts' classes are full: on provisioned v2 an account's IOPS, not its 50-share limit,
  bind first (34 minimum-size shares). The portal warns at 80 %, and the install docs size the account list for the
  expected projects.
- **Repositories in a project share their storage.** One busy or runaway repository uses the project's quota,
  throughput and IOPS, and a hung or failed volume takes every repository of the project with it. The per-repository
  lock keeps pushes independent, but nothing isolates their I/O. Projects with very large repositories can be split.
- **No storage-enforced quota or bill per project on EFS (answers 13 and 15).** An access point has no size limit,
  so the project quota is Stashyard's check in `pre-receive`, not a limit the storage enforces. Anything writing
  outside a push (a repack, an admin on a node) is not stopped, and a bug in the check is not caught by storage. All
  projects on a file system share one bill, one throughput and IOPS budget, and one AWS Backup; per-project cost is
  Stashyard's usage report, and a noisy project can slow the others on its file system.
- **No per-project snapshot on EFS.** A whole-project restore on EFS rebuilds the project from its repositories'
  bundle chains, at most a day old, which takes time in proportion to the project's size.
- **Only two drivers (decision 2).** By the owner's answer only isolating drivers are accepted: `file.csi.azure.com`
  with NFS and `efs.csi.aws.com` in `efs-ap` mode. On-premises clusters with only CephFS, Longhorn or a plain NFS
  server cannot run the Git server.
- **The reclaim policy decides what a deleted PVC takes with it.** With `Delete`, the chart's default, deleting a
  project's PVC deletes its Azure share or EFS access point at once, and so does anything else that deletes the PVC,
  such as deleting the release namespace; Stashyard's retention, Azure snapshots and the bundle exports are the
  safety net. With `Retain`, volumes survive, but Stashyard cannot see or delete PersistentVolumes, so released ones
  wait for an administrator, from Stashyard's list.
- **Cold starts.** A sleeping project's first caller waits 10 to 30 s, and longer if the cluster must add a node.
  Clients with short timeouts (some CI plugins) may fail that first call. `min_replicas` and `prewarm` remove it for
  projects that need it; phase 2 measures the real time.
- **Database connections.** Every working project pod holds its own small pools, so the client connection count grows with
  awake project pods. PgBouncer bounds what reaches PostgreSQL (about 250 server connections at the target), at the
  cost of a new component in the chart, queueing when its pools are full, and request code that must avoid what
  transaction mode rules out; a code path that slips a session `SET` or a named prepared statement through it fails in
  CI's kind cluster, which runs the chart's PgBouncer.
- **The controller's rights.** The main pods can create PVCs and Deployments in their namespace, with no
  cluster-scoped right. Without the chart's admission policy, a compromised main pod could claim an existing
  PersistentVolume by name (`spec.volumeName`), such as an administrator's `hostPath` volume, or mount an inline
  volume in a Deployment; with it, that depends on the policy's CEL rules being right, which phase 2a tests one
  refusal at a time. An install that removes the policy loses that protection, so startup checks that it is present
  and bound.
- **Draining long streams.** Upgrades and scale-downs wait up to `drainTimeout` for running clones and pushes on both
  tiers, so a rolling upgrade is slow, and a stream longer than the drain time is cut and must be retried.
- **The controller is a new moving part.** If it stops, running projects keep serving, but sleeping projects cannot
  wake and new projects cannot start. It runs on every main pod with one leader, so it fails over as other singleton
  jobs do.
- **CI exercises only `nfs.csi.k8s.io`, which release builds refuse.** kind has neither Azure Files nor EFS, so the
  drivers the product supports (their mounting, access points, `fsGroup` handling, mount options and TLS tunnels) are
  tested only in the credential-gated `test/live` jobs of phase 4, which do not run on every change. A regression
  there is found at release, not in review; the release checklist requires a green `test/live` run on both
  providers.
- **Git is not visible to Trivy by itself.** A git built from source is not in a package database; the SBOM entry and
  the advisory check cover it, but a gap between a Git advisory and a rebuilt image remains.
- **Git on NFS, and NFSv4.1 in particular (decisions 1 and 2).** GitLab removed NFS for Git repository storage in
  15.6 and says Gitaly supports only local storage "for performance and consistency reasons"
  ([Gitaly](https://docs.gitlab.com/administration/gitaly/)). Bitbucket Data Center supports NFSv3 for its shared
  home and NFSv4 (and so EFS) only once all repositories are on Bitbucket Mesh
  ([cluster setup](https://confluence.atlassian.com/bitbucketserver/set-up-a-bitbucket-data-center-cluster-996641208.html)).
  Azure Files and EFS speak only NFSv4.1 (EFS has no NFSv3), so Stashyard runs Git on a protocol version neither of
  the established servers supports for repositories. Git's own lockfile and rename guarantees hold on NFSv4.1, but
  the evidence for the whole stack is the phase 2 and phase 4 tests, not prior art. Large repositories with many refs and loose objects do many small metadata operations, the slowest thing on
  network file systems (Azure: up to 35,000 metadata IOPS per share). Phase 2 measures the budget on every provider
  before Git is enabled anywhere.
- **The lock and long operations (decision 3).** A push holds the lock only for its hook phase, but a merge on a very
  large repository, or maintenance, holds it for seconds to minutes, and pushes wait or fail after 30 s. Maintenance
  windows and geometric repacking keep this short.
- **`git replay` is experimental** in Git, and its interface may change (2.53 already changed its default to update
  refs itself). Rebase and merge has a fallback, the per-commit `merge-tree`.
- **Building Git needs Rust from Git 3.0.** The image build grows a Rust toolchain stage, and Git's minimum supported
  Rust version becomes a build dependency to track.
- **Bitbucket compatibility is a moving target.** Atlassian changes endpoints between major versions: `blocker-comments`
  replaced tasks (removed in 9.0), `default-branch` replaced `branches/default`, and the build-status API moved into
  `/rest/api` in 7.14. Clients probe `application-properties`; Stashyard reports 10.2.11, the current LTS
  ([answer 9](#owner-decisions)), while the current release is 11.0. Moving to the next LTS is a deliberate change of
  `git.bitbucket.version` and of the golden files together. Bitbucket Data Center itself is exempt from Atlassian's Data Center end of life of 28 March 2029 and
  continues under a hybrid licence ([Data Center end of life](https://www.atlassian.com/licensing/data-center-end-of-life)),
  so the target keeps moving.
- **TLS tunnels belong to the CSI drivers.** Encryption in transit runs inside the EFS CSI driver (`efs-utils`) and
  the Azure Files CSI driver (AZNFS). NFS mounts are `hard`, so if a driver's node pod and its tunnels die, every Git
  process on that node's mounts blocks until the driver is back. Stashyard cannot prevent that; the install docs ask
  for driver upgrades one node at a time, and phase 4 measures the stall.
- **Repack doubles usage.** A full repack briefly needs about twice the repository's size, on top of the rest of the
  project. Maintenance runs one repository per project at a time and is skipped when free space is short (see Quota),
  so a repository in a nearly full project may go unrepacked until the project's volume is grown.
- **Moves under the lock.** Moving a large repository holds its lock while the last changes are copied, so pushes to
  it wait or fail for that time. The unlocked first copy keeps this short, but a repository with many new loose
  objects since the first copy holds it longer.
- **MCP churn.** The 2026-07-28 revision was a breaking redesign. The SDK absorbs it, but clients in the field still
  speak 2025-11-25, so both stay tested.
- **Index staleness.** Search answers from the last indexed commit, normally a minute behind a push, and longer if
  the search tier is down or the queue backs up; a full rebuild takes about 3 to 6 hours at the target ([search pods](#code-search)), which
  `sets: 2` hides. Results
  carry the indexed commit and the portal marks stale repositories, the lag has an alert, and `git grep` is always
  exact for one repository.
- **Index disk.** Shards take about 3 to 3.5 times the indexed text, per search set, on block volumes the operator
  sizes; a repository past `maxRepoSize` or a file past `maxFileSize` is skipped, not truncated. The ratio is
  Zoekt's and GitLab's published figure, not yet this project's; phase 9 measures it.
- **Zoekt as a dependency.** It is a library without tagged releases, maintained by Sourcegraph for its own product;
  its index format and API change with that product. Stashyard pins a commit, vendors it, wraps it behind its own
  query language and API so callers never see Zoekt's, and rebuilds the index (background wakes) when the pinned
  format changes. If it were abandoned, the pinned copy keeps working and can be forked; the alternative engines
  are under [Alternatives](#alternatives-considered).
- **A permission leak through search.** Search returns content from many repositories at once, so a bug in the
  filter would leak code. The filter runs inside the engine before any limit, the main pod re-checks every result,
  shards hold no permissions, and phase 9's leak table and mutation check guard it.
- **Expensive queries.** RE2 bounds a regular expression's time by the input, but an expression with no trigram to
  narrow it would scan the whole index. Such expressions are refused unless a `repo:` or `project:` filter narrows
  them to at most 100 repositories, each search pod runs at most 2 × CPUs searches at once (`503` past a short
  wait), and the query, regular-expression and result limits, the 10 s cap and the rate limits bound one caller.
  Search pods are separate from Git and main pods, so a search load cannot slow pushes.
- **Bot approvals.** Bots that approve pull requests are an obvious path around review. The defaults are strict
  (`approvalsCount: false`, `mayApproveOwn: false`), and loosening them is audited.

## Alternatives considered

- **Code search in PostgreSQL** (`pg_trgm` trigram indexes over file contents). It needs no new component, but puts
  every indexed file and every search on the primary database, with an index many times the text, which the owner
  ruled out; trigram indexes there also give no ranking and no symbol search.
- **Elasticsearch or OpenSearch for code search**, as Bitbucket Data Center and GitLab's advanced search do. A JVM
  cluster to run and upgrade, tokenization built for prose rather than code, and no linear-time regular
  expressions; GitLab added Zoekt beside it for exact and regex search.
- **`git grep` across every repository** at query time. Exact and with no index, but it would wake every project and
  run up to 60,000 processes per query.

- **One share per repository.** The first version of decision 1, with each repository its own share. It gives the
  most isolation, but Azure bills every share at a 32 GiB minimum, so a thousand small repositories cost a thousand
  minimums; and every share needs
  its own volume and, in this design, its own Git pods. The owner replaced it with one share per project on 2026-12-16, keeping per-project
  quota, bill and snapshots at a fraction of the cost and resource count.
- **Standalone `Microsoft.FileShares` shares on Azure.** They need no storage account and allow 10,000 shares per
  subscription and region, but the Azure Files CSI driver documents mounting only shares in storage accounts, and
  their Go SDK is pre-1.0. The owner chose classic shares, which AKS mounts today ([answer 10](#owner-decisions)).
- **Static PersistentVolumes created by the controller** (the default before answer 15). Stashyard would create each
  project's Azure share or EFS file system through the cloud APIs, then a PersistentVolume pre-bound to the project's
  PVC. It gave a separate EFS file system, bill and backup per project, but needed a cluster-scoped ClusterRole on
  PersistentVolumes, cloud rights to create storage, an admission policy on PV names, drivers and claims, and it
  spent EFS mount targets per project (1,400 per VPC). The owner chose dynamic provisioning instead
  ([answer 15](#owner-decisions)).
- **An EFS file system per project with dynamic provisioning.** The EFS CSI driver provisions access points only, so
  a file system per project would mean a StorageClass per project, made by the operator or by a controller with
  cluster rights. Projects that need their own EFS bill go on another file system and class instead.
- **A folder per repository on a single backend** (one share or NFS export for the whole cluster). It is the simplest
  and cheapest, with one mount per node, but it gives no quota, bill or snapshot per project or repository, and one
  hung or full share stops every repository. It does not meet decision 1, and decision 2 excludes a plain
  NFS-directory provider.
- **Creating a project's volume when the project is created.** It would make a repository's creation always instant,
  but every empty project would pay Azure's minimum. The volume is created with the first repository instead, and
  admins can provision it ahead.
- **A privileged mount helper on every node** (`stashyard-mountd`, a DaemonSet with hostPath and mount propagation,
  so main pods could see any share). It was this record's first design. It needed a privileged DaemonSet, a mount
  socket, its own tunnel management and a VM variant, and it put every share on every node. The owner chose
  per-project Git pods instead ([answer 4](#owner-decisions)), which need nothing privileged.
- **Git on VMs and Docker.** Without Kubernetes there is no way to start a pod per project with its own volume, and
  supporting a second runtime would double the storage and failure-mode work. Rejected by the owner.
- **One pool of Git pods mounting every share.** Fewer Deployments, but every pod would mount every project's
  volume, which a pod cannot gain at run time, and one project's hung share would stall all of them.
- **`git clone --mirror` between pods for moves and imports.** It would need git's HTTP transport (`NO_CURL` removes
  it, and `protocol.allow=never` forbids transports) and project pods able to reach each other or the internet.
  Bundles streamed through a main pod, and a Go fetch on main pods for imports, keep project pods closed.
- **Dynamic Client Registration for MCP.** Deprecated in MCP 2026-07-28 and an open endpoint; Client ID Metadata
  Documents and pre-registration cover the same clients.
- **Mounting from inside the Stashyard process** with a userspace NFS client. Git needs a kernel file system, so only
  go-git could use it, and go-git was rejected. A privileged Stashyard container was rejected as well: it would give the
  whole server root-level mount rights.
- **Attaching each project's PVC to the main pods by rolling them.** Every new project would restart every main pod.
  Rejected.
- **`git http-backend` as CGI.** It works, but it moves authentication and locking into environment variables and a
  second process boundary. Gitea and GitLab's Workhorse both run `upload-pack` directly instead.
- **go-git** for transport and merges. It lacks a three-way merge and protocol v2 serving, and adds a second Git
  implementation on the same files.
- **OpenSSH with `AuthorizedKeysCommand`.** It needs root, a shell and a separate host-key distribution.
- **An MCP server as a separate process,** for example FastMCP in Python. That is a second runtime and a second auth
  stack. Decision 13 chose native Go.
- **Reading `rules.yaml` from the default branch,** as DevSensei does. That is simpler, but release branches could not
  carry their own rules; the owner chose the target branch ([answer 8](#owner-decisions)). The target branch, falling back to the default branch, keeps DevSensei's behaviour when only
  one file exists.

## Future work

Not in version 1, and not contradicted by anything above:

- **Remote Git repositories.** Pull-through caches of GitHub and GitLab repositories, so builds and submodules fetch
  through Stashyard. Clients would use `git config url.https://<stashyard>/remote/github/.insteadOf
  https://github.com/`. They would need a `kind` on `git_repositories` (`local` today) and an upstream fetch under the
  same lock with single-flight (ADR 0006).
- **Virtual Git repositories.** One URL that routes to a local or a cached repository by name, as virtual package
  repositories do.
- **Push mirroring** to other Git servers, and pull mirroring.
- Forks and personal repositories, auto-merge, Code Insights, commit comments, reactions and suggestions, and
  server-side commit signing.
- **Code search extras:** Bitbucket's undocumented `/rest/search/latest/search`, delta index builds (re-indexing only
  changed files), search of commit messages and diffs, and saved searches with notifications.
- Git on VMs and Docker installs, if ever needed.

## Open questions

Facts this record relies on that could not be verified from primary sources while it was written, and choices left
for a later phase. Each is settled in the phase named.

1. **Azure Files CSI parameters** (phase 2a and 4). The parameter names in this record (`protocol`,
   `storageAccount`, `resourceGroup`, `skuName`, `rootSquashType`, `mountPermissions`, `fsGroupChangePolicy`,
   `provisionedIOPS`, `provisionedBandwidth`, `encryptInTransit`) were read in the driver's parameter list. Not
   confirmed there: that the `PremiumV2_*` SKUs work with `protocol: nfs` in a pre-created account (the page says
   NFS needs a Premium account and lists v2 SKUs, but not the two together), how encryption in transit is turned on
   for a pre-created account's NFS shares, and that `VolumeSnapshot` creation and restore work for NFS shares (the
   page recommends driver v1.33.4 or later "for NFS snapshot restore support").
2. **EFS CSI parameters and limits** (phase 2a and 4). `provisioningMode: efs-ap`, `fileSystemId`, `directoryPerms`,
   `uid`, `gid`, `gidRangeStart` and `gidRangeEnd` (50,000 to 7,000,000 by default, unused when `uid` and `gid` are
   set; this record sets a range of its own), `basePath`, `subPathPattern` (default `/${.PV.name}`), `ensureUniqueDirectory` (default true),
   `reuseAccessPoint` (default false) and the controller flag `--delete-access-point-root-dir` were read in the
   driver's parameter documentation. The access-point limit is **10,000 per file system** by default, raisable,
   on AWS's EFS quotas page; the driver's docs state no limit, and the 1,000 sometimes quoted is not on either page.
   Not confirmed:
   - that `${.PVC.namespace}/${.PVC.name}` in `subPathPattern` makes nested directories as written;
   - that the access point presents every request as the class's `uid` and `gid`, as EFS access points do in general;
   - the exact IAM actions the driver's controller role needs, taken from its example policy as remembered;
   - that with `gidRangeStart`/`gidRangeEnd` the driver sets the access point's **uid** as well as its gid from the
     range (if it sets only the gid, a shared uid with mode `700` gives no separation, and the classes use
     `directoryPerms: "770"` with the distinct gid instead), and that the kubelet's `fsGroup` handling leaves EFS
     volumes alone;
   - the `Null` condition form on `elasticfilesystem:AccessPointArn` in a `Deny` statement: the key name was read
     on AWS's page, which shows it only in `StringEquals`; the `Null` operator is IAM's general one.
3. **Mount options and the mount check** (phase 2a and 4). AWS says EFS does not support `nconnect`, so EFS classes
   leave it out. Whether the Azure driver passes `nconnect` through with AZNFS encryption in transit, whether either
   driver adds `lookupcache` itself, and that `/proc/self/mountinfo` inside the pod shows the NFS options the node
   mounted with (it shows the mount as the pod's mount namespace sees it) are checked in phase 2a. Also that
   `mountPermissions: "0770"` with `fsGroupChangePolicy: OnRootMismatch` and the pod's `fsGroup` leave the root of an
   Azure NFS share writable by group 65532.
4. **Hard-linked retired packs across NFS clients** (phase 2b). That a reader on another client keeps reading a pack
   whose path was replaced, while a hard link keeps the inode alive, is this record's design assumption, not a
   documented guarantee. Phase 2b tests it and falls back as described under Maintenance.
5. **Reftable on NFS** (phase 2b). Git's docs say nothing about NFS for reftable; Git 3.0 plans to make it the
   default for new repositories. Whether Stashyard switches is decided after testing.
6. **`refs/pull-requests/<n>/from` as a documented fetch target in Bitbucket 10 and 11.** Community threads use it;
   an Atlassian KB calls these refs internal. Stashyard advertises it because CI tools fetch it.
7. **Bitbucket project deletion and repository moves.** That Bitbucket refuses to delete a project with
   repositories, and that a `PUT {R}` with a different `project.key` moves a repository, are taken from Bitbucket's
   behaviour as commonly documented; the status codes were not checked against the OpenAPI description (phase 7).
8. **Bitbucket's prose paging guide** renders client-side and was not read. Paging follows the OpenAPI schemas
   (`RestPage`), which were.
9. **Bitbucket Data Center's exemption from end of life** was read from search excerpts of Atlassian's licensing
   pages, whose direct fetch was truncated.
10. **DevSensei.** The full JSON Schema (served only by a running Bitbucket at
    `/rest/codeowners/1.0/devsensei/schema`), the required form of `shared:`, and the "labels" attribute are not
    documented publicly. The importer reports what it does not know.
11. **MCP.** Whether FastMCP 4 speaks 2026-07-28 (2025-11-25 is enough for the tests); that tool annotations
    (`readOnlyHint`, `destructiveHint`) are unchanged in 2026-07-28, as its changelog lists no change; and whether the
    go-sdk v1.9.1 tag, which pkg.go.dev flags as not the latest, is a pre-release. The authorization text of
    2026-07-28 was read (resource server role, RFC 9728 metadata, RFC 8707 `resource`, audience checks, scope
    challenges, `iss` per RFC 9207, Client ID Metadata Documents recommended, Dynamic Client Registration deprecated).
    Not checked: which client registration methods Claude Desktop and the IDE clients support today. A client that
    supports neither metadata documents nor pre-registration could not use OAuth with Stashyard until it does, and
    would use an API key meanwhile.
12. **Kubernetes RBAC verbs and the `volumesnapshots` resource** are the standard ones; the RBAC page's verb table
    was not read in full.
13. **Git client and proxy timeouts during a cold start.** That stock Git over HTTPS waits through a 10 to 30 s cold
    start without a total timeout (it has only the optional `http.lowSpeedLimit`), which CI plugins impose their own,
    and the default idle timeouts of common ingresses and load balancers (60 s is assumed for ingress-nginx and the
    AWS ALB) are to be measured in phase 2, not taken from docs.
14. **Trivy and the git SBOM entry** (phase 2b). Whether Trivy matches a `pkg:generic/git` SBOM entry against Git's
    advisories is not known; the separate advisory check in CI does not depend on it.
15. **Version facts not re-checked at the latest review** (before the phase that needs each). The design does not
    depend on any of them being exact:
    - MCP 2026-07-28 being stateless with `server/discover`, and go-sdk v1.9.1's `Stateless: true` option. If either is
      wrong, the server runs the SDK in its stateless mode on 2025-11-25, which the tools already support (phase 1).
    - The `Microsoft.Storage` api-version 2026-09-01 for classic shares (phase 4).
    - Git 2.56.1 as the current release, and Rust being on by default since 2.55 (phase 2b).
    - `git replay --ref-action` for rebase-and-merge; if absent, `git replay` output is applied with
      `git update-ref --stdin` (phase 5).
    - distroless publishing only Debian 13 variants (phase 2b).
16. **Facts introduced in review and not verified** (phase 2a):
    - Go's default limit of 10,000 OS threads (`debug.SetMaxThreads`), which bounds hung-mount probes in a project
      pod;
    - that Git honours `uploadpack.packObjectsHook` only from protected configuration, so the `-c` override is
      belt and braces.
17. **The admission policy** (phase 2a). That a PVC with `spec.volumeName` set can claim an existing unbound
    PersistentVolume, which is why the policy forbids it, is Kubernetes' documented pre-binding behaviour as
    remembered; the fetched page was cut off before that section. The admission policy itself:
    `ValidatingAdmissionPolicy` being stable in `admissionregistration.k8s.io/v1`
    since Kubernetes 1.30, and taking parameters from a ConfigMap, were read on its Kubernetes page. That
    `matchConditions` can test `request.userInfo.username` was not read there (that part of the page was not
    reached); if it cannot, the binding matches all requests and the rules exempt everything but the main pods'
    ServiceAccount inside the expressions.
18. **pgx through PgBouncer** (phase 2a). That `QueryExecModeExec` handles every query the project pods run (it takes
    parameter types from the Go types, so ambiguous parameters need explicit casts), checked by running CI's kind
    cluster through the chart's PgBouncer.
19. **Bundle transfer details** (phase 2a). That `git bundle unbundle` accepts a bundle read from a file on the share
    with `protocol.allow=never` set (it uses no transport), and that `git bundle create` with `--all --not <oids>`
    succeeds or reports an empty bundle cleanly when nothing changed, are to be checked; the move job treats "no
    change" by comparing refs first.
20. **Killing Git on a hung mount.** That `SIGKILL` ends a process blocked on a `hard` NFS mount (the kernel's NFS
    client waiting killably) is assumed for the 10 s fail-stop deadline; phase 2a checks it against a stopped NFS
    server.
21. **Bitbucket's search endpoint** (phase 9). `/rest/search/latest/search` is named in community posts as the endpoint
    behind Bitbucket's search page, but not documented by Atlassian; the REST reference page for search did not render
    when fetched. Version 1 does not serve it ([Code search](#code-search)).
22. **Zoekt details not read in its docs** (phase 9, checked against the pinned source): the repository-id filter (`query.RepoIDs`), the
    limit of 64 branches per repository (a branch bit mask), case-insensitive matching unless a term has upper case,
    and which ctags binaries it supports (the docs recommend universal-ctags; its source also has scip-ctags support).
    Its licence (Apache-2.0), trigram index and Go regular expressions were read in its README, design notes and
    query syntax.

## Appendices

### Appendix A: Bitbucket REST API v1 endpoints

Part of [The Bitbucket DC REST API subset](#the-bitbucket-dc-rest-api-subset).

In the paths below, `{P}` is `/rest/api/1.0/projects/{projectKey}` and `{R}` is
`{P}/repos/{repositorySlug}`.

| Area | Endpoints |
| --- | --- |
| System | `GET /rest/api/1.0/application-properties` (reports `version` `10.2.11` from `git.bitbucket.version`, and `displayName: "Stashyard"`) |
| Projects | `GET`/`POST /rest/api/1.0/projects`; `GET`/`PUT`/`DELETE {P}` |
| Project permissions | `GET`/`PUT`/`DELETE {P}/permissions/users` and `{P}/permissions/groups` (`?name=&permission=`) |
| Repositories | `GET /rest/api/1.0/repos` (search); `GET`/`POST {P}/repos`; `GET`/`PUT`/`DELETE {R}`. A `PUT {R}` with a different `project.key` moves the repository (see [Storage](#storage-one-share-per-project)); it answers with the repository in its new project, `INITIALISING` until the copy finishes |
| Repository permissions | `GET`/`PUT`/`DELETE {R}/permissions/users` and `{R}/permissions/groups` |
| Branches | `GET`/`POST {R}/branches`; `GET`/`PUT {R}/branches/default` and `{R}/default-branch`; `POST`/`DELETE /rest/branch-utils/1.0/projects/{projectKey}/repos/{repositorySlug}/branches` |
| Tags | `GET`/`POST {R}/tags`; `GET {R}/tags/{name}`; `POST /rest/git/1.0/projects/{projectKey}/repos/{repositorySlug}/tags`; `DELETE /rest/git/1.0/.../tags/{name}` |
| Commits and files | `GET {R}/commits`; `GET {R}/commits/{commitId}`; `GET {R}/commits/{commitId}/changes`; `GET {R}/commits/{commitId}/diff/{path}`; `GET {R}/compare/commits`, `{R}/compare/changes`, `{R}/compare/diff{path}`; `GET {R}/diff/{path}`; `GET {R}/browse[/{path}]`; `GET {R}/files[/{path}]`; `GET {R}/raw/{path}`; `PUT {R}/browse/{path}` (edit a file as a commit, branch protection applies) |
| Build status | `GET`/`POST`/`DELETE {R}/commits/{commitId}/builds`; legacy `GET`/`POST /rest/build-status/1.0/commits/{commitId}`; `GET /rest/build-status/1.0/commits/stats/{commitId}`; `POST /rest/build-status/1.0/commits/stats` |
| Pull requests | `GET`/`POST {R}/pull-requests`; `GET`/`PUT`/`DELETE {R}/pull-requests/{id}`; `GET {R}/pull-requests/{id}.diff` and `.patch`; `GET .../{id}/activities`, `/changes`, `/commits`, `/diff/{path}`, `/merge-base`; `GET`/`POST .../{id}/merge`; `POST .../{id}/decline`; `POST .../{id}/reopen` |
| Reviewers | `GET`/`POST`/`DELETE .../{id}/participants`; `PUT`/`DELETE .../{id}/participants/{userSlug}` (status `APPROVED`, `NEEDS_WORK`, `UNAPPROVED`); legacy `POST`/`DELETE .../{id}/approve`; `GET`/`PUT`/`DELETE .../{id}/review` (draft review) |
| Comments and tasks | `GET`/`POST .../{id}/comments`; `GET`/`PUT`/`DELETE .../{id}/comments/{commentId}` (`?version=`); `GET`/`POST .../{id}/blocker-comments`; `GET`/`PUT`/`DELETE .../{id}/blocker-comments/{commentId}` |
| Dashboard | `GET /rest/api/1.0/dashboard/pull-requests`; `GET /rest/api/1.0/inbox/pull-requests` and `/count` |
| Settings | `GET`/`POST {R}/settings/pull-requests` (merge strategies and checks) |
| Default reviewers | `GET /rest/default-reviewers/1.0/projects/{projectKey}[/repos/{repositorySlug}]/conditions`; `POST .../condition`; `PUT`/`DELETE .../condition/{id}`; `GET .../repos/{repositorySlug}/reviewers` (stored as admin settings, combined with `rules.yaml`) |
| Required builds | `GET .../required-builds/1.0/projects/{projectKey}/repos/{repositorySlug}/conditions`; `POST .../condition`; `PUT`/`DELETE .../condition/{id}` |
| Branch permissions | `GET`/`POST /rest/branch-permissions/2.0/projects/{projectKey}[/repos/{repositorySlug}]/restrictions`; `GET`/`DELETE .../restrictions/{id}` |
| Webhooks | `GET`/`POST {P}/webhooks` and `{R}/webhooks`; `GET`/`PUT`/`DELETE .../webhooks/{webhookId}`; `POST .../webhooks/test`. Bitbucket's event names (`repo:refs_changed`, `pr:opened`, `pr:from_ref_updated`, `pr:reviewer:approved`, `pr:merged`, `pr:declined`, `pr:comment:added` and the others) and payload shapes, delivered by the existing outbox. A webhook's `secret` signs with `X-Hub-Signature`, as Bitbucket does |
| Users and keys | `GET /rest/api/1.0/users` (`?filter=`); `GET /rest/api/1.0/users/{userSlug}`; `GET`/`POST`/`DELETE /rest/ssh/1.0/keys`; `GET`/`DELETE /rest/ssh/1.0/keys/{keyId}` |

### Appendix B: MCP tools

Part of [MCP for every repository type](#mcp-for-every-repository-type).

| Area | Tools | Needs |
| --- | --- | --- |
| Repositories (packages and images) | `repositories_list` (format, kind), `repository_get` | read |
| Artifacts | `artifacts_search` (path or purl text, properties, repository, format), `artifact_get` (metadata, checksums, properties, vulnerability summary), `artifact_tree` (folder listing), `artifact_read_text` (UTF-8 files up to 1 MiB, such as `pom.xml` or `package.json`), `package_versions` (by purl or format coordinates) | read |
| Artifacts, writes | `artifact_properties_set`, `artifact_properties_delete` | annotate |
| | `artifact_delete` (destructive, honours legal holds and pins) | delete |
| Images | `image_tags`, `image_manifest` (platforms, layers, referrers), `image_scan_result` | read |
| Vulnerabilities | `vulnerabilities_for_artifact`, `vulnerability_exceptions_list` | read |
| Builds | `builds_list`, `build_get` | read |
| Git projects and repositories | `git_projects_list`, `git_repos_list`, `git_repo_get` | `PROJECT_READ`/`REPO_READ` |
| Git content | `git_branches_list`, `git_tags_list`, `git_commits_list` (ref, path, limit), `git_commit_get`, `git_tree_list`, `git_file_read` (up to 1 MiB, text), `git_compare` (diff between refs, truncated as above), `git_grep` (one repository at any ref, a fixed string or a POSIX extended regular expression with `git grep -F` or `-E`, never `-P`, at most 500 matches and 10 s) | `REPO_READ` |
| Code search | `code_search` (query in the [code search](#code-search) language, optional `repo`, `project`, `branch`, `lang` and `file` filters, `limit` up to 100): ranked matches across every readable repository from the index, with repository, branch, indexed commit, path, line, ranges and context | `REPO_READ`, per repository, filtered before any limit |
| Git writes | `git_branch_create`, `git_branch_delete`, `git_commit_files` (one commit of up to 100 files and 10 MiB onto a branch, under the lock and branch protection), `git_tag_create` | `REPO_WRITE` |
| Pull requests | `pr_list`, `pr_get`, `pr_diff`, `pr_changes`, `pr_commits`, `pr_activities`, `pr_comments_list`, `pr_merge_check` (vetoes) | `REPO_READ` |
| Pull requests, writes | `pr_create`, `pr_update` (title, description, reviewers, draft), `pr_comment_add` (general, reply or inline with path and line), `pr_task_add`, `pr_task_resolve`, `pr_review_set` (approve, needs work, unapprove), `pr_decline`, `pr_reopen`, `pr_merge` (strategy, message) | `REPO_READ` to comment and review; `REPO_WRITE` to create, merge or decline |
| Build status | `build_status_list`, `build_status_set` | read / `REPO_WRITE` |
| Rules | `rules_validate` (parse and validate a `rules.yaml` text against the schema, without committing) | `REPO_READ` |

### Appendix C: the `devsensei.yaml` mapping

Part of [The rules file](#the-rules-file-stashyardrulesyaml).

What DevSensei documents, at
[help.elevatic.com/devsensei-onpremise](https://help.elevatic.com/devsensei-onpremise/config-file-specification).
The vendor is Elevatic: formerly Mibex Software's "Code Owners for Bitbucket", then Communardo.

- **The file.** `devsensei.yaml` at the repository root, read from the default branch.
- **Top-level keys** `workflows`, `includes`, `shared` and `run-schedule`. A workflow has `name`, `conditions`,
  `retrigger-on`, `actions`, `merge-checks` and `custom-attributes`.
- **Conditions** are expressions such as `destination ~= 'release/*'`, `not(draft)` and `count(approved-by) >= 3`,
  with `and:` and `or:` blocks.
- **`custom-attributes`:**
  - `custom-groups`: a name mapped to users (`@alice`, e-mail addresses) and groups (`@@group`);
  - `codeowners.rules`: CODEOWNERS lines, where the last match wins and `!pattern` excludes.
- **Actions** include:
  - `add-reviewers` (`members: codeowners` or a list, `assignment-limit`, `assignment-routing: {random: n}` or
    `{least-busy: n}`, `strategy`);
  - `add-watchers`, `unapprove`;
  - `add-comment` (`task: true` makes a task);
  - `add-checklist`, `decline`, `suggest-description`, `schedule-auto-merge`.
- **`merge-checks` entries:**
  - a custom check (`title`, `check`);
  - `minimum-approvals: n`, `minimum-successful-builds: n`, `no-open-tasks`;
  - `codeowners-check` (CODEOWNERS `Check(@@group >= n)` lines);
  - `team-approval`.

The importer maps:

| devsensei.yaml | rules.yaml |
| --- | --- |
| `custom-groups` | `groups` (`@@group` names resolved against imported groups) |
| `codeowners.rules` lines | `codeOwners` entries, order kept, `!` exclusions kept |
| workflow `conditions` on `destination` (`=`, `~=`) | a `branches[].match` per distinct destination pattern |
| `merge-checks: minimum-approvals: n` | `checks.minApprovals: n` |
| `minimum-successful-builds: n` | `checks.buildsGreen.minSuccessful: n` |
| `no-open-tasks` | `checks.tasksResolved: true` |
| `codeowners-check: Check(@@g >= n)` | `checks.codeOwnerApprovals: n`, scoped to `g`'s paths. Combinations with `\|`, `&`, `OverallCheck` and `AllGroupsCheck` that do not map are reported |
| custom `check` expressions over supported attributes | `checks.custom` |
| `add-reviewers` with `members`, `assignment-routing.random` | `defaultReviewers` with `pick.random` |
| conditions on `author` used to treat bots | reported, for a person to turn into a `bots` entry |
| `add-comment`, `add-checklist`, `decline`, `suggest-description`, `schedule-auto-merge`, `unapprove`, `add-watchers`, `team-approval`, `retrigger-on`, `includes`, `run-schedule`, Jira attributes, `least-busy` routing | not mapped; listed in the report |

- **The conversion is never silent.** It writes `.stashyard/rules.yaml` plus a report of every unmapped or
  approximated line, and proposes them as a pull request authored by the importer's bot account, as DevSensei's own
  CODEOWNERS migration does.
- **Not in the public docs:**
  - the full JSON Schema, which is served only by a running Bitbucket at `/rest/codeowners/1.0/devsensei/schema`;
  - how `shared:` must be written (the docs show both a mapping and a list);
  - a "labels" attribute the migration page mentions.

  The importer treats keys it does not know as "not mapped" and reports them. It never guesses.

### Appendix D: the Bitbucket DC importer

Part of [The Bitbucket DC importer](#the-bitbucket-dc-importer).

| Step | Bitbucket calls | Mapping |
| --- | --- | --- |
| Users and groups | `GET /rest/api/1.0/admin/users`, `/admin/groups`, `/admin/groups/more-members` (system admin), or `/rest/api/1.0/users` | By username, then by e-mail, onto existing Stashyard users, which come from SSO, LDAP or SCIM. Unmatched users become disabled placeholder users (`source = 'import:bitbucket'`, external id = Bitbucket user id), so authorship is kept. An admin can merge a placeholder into a real user later. Groups map by name onto Stashyard groups, created if missing, with members only where users matched |
| Projects | `GET /rest/api/1.0/projects`; `{P}/permissions/users` and `/groups` | Same key, name and description; grants as is. No volume is created for a project until its first repository is imported, so empty Bitbucket projects cost nothing |
| Repositories | `GET {P}/repos`; `{R}`; `{R}/permissions/users` and `/groups`; `{R}/settings/pull-requests`; `/rest/default-reviewers/1.0/.../conditions`; `/rest/branch-permissions/2.0/.../restrictions`; `/rest/required-builds/1.0/.../conditions`; `{R}/webhooks` | Same slug; settings, restrictions, conditions and webhooks to their tables. Webhook secrets cannot be read and must be re-entered; the report lists them |
| Content | A fetch by Stashyard's own Go smart-HTTP client on a main pod: protocol v2 `ls-refs` and `fetch` with the token, for `refs/heads/*`, `refs/tags/*` and `refs/pull-requests/*`. The pack is streamed to the target project pod, indexed there with `git index-pack --stdin --fix-thin`, and the refs are set with `git update-ref --stdin`, with no hooks and no checks. A re-run sends the current tips as `have`s, so it fetches only a thin pack of what changed | Objects and refs byte for byte; commit ids do not change. Bitbucket keeps `refs/pull-requests/<n>/from` only while a pull request is open, so the commits of declined pull requests whose branch was deleted, and the earlier commits of rebased or force-pushed pull requests, may be missing. Comments anchored to missing commits are imported with their anchor kept but shown as outdated without a diff, and the report lists every pull request and comment affected |
| Pull requests | `GET {R}/pull-requests?state=ALL&order=OLDEST`; per pull request `/activities`, `/blocker-comments`, `/participants` | Same numbers, states, refs, authors, timestamps (Bitbucket's millisecond epochs), reviewers and statuses with reviewed commit, comments with threads and anchors, tasks, and merge and decline activities. `next_pr_number` continues after the highest |
| Build statuses | `GET /rest/build-status/1.0/commits/{id}` for the heads of open pull requests and each branch head | Copied |
| Keys | `GET /rest/ssh/1.0/keys?user=` (admin); `/rest/keys/1.0/projects/{p}[/repos/{r}]/ssh` | See the key rules below |
| Rules | `GET {R}/raw/devsensei.yaml?at=<default branch>` | Converted as above, proposed as a pull request |

- **Storage per project.** Before the first repository of a project is imported, the importer provisions the
  project's volume and waits for it. Each repository's fetched pack is measured as it streams, and the
  project's quota, and on Azure its provisioned size, is raised if needed to the project's imported size plus its
  largest repository (the repack headroom above), and at least `git.storage.azure.defaults` on Azure. A run with
  `--dry-run` reports the size each project will need. Every repository lands in its own project's volume, so a
  project's repositories can be imported in parallel without blocking each other.
- **SSH keys.** `ssh_keys.fingerprint` is unique, because a key must identify exactly one principal. So:
  - **User keys** go onto the matched user. A user key of a placeholder user is imported, disabled, with that user.
  - **An access key** (a key granted on projects or repositories, not owned by a user) becomes one service account per
    distinct key, named `bb-key-<fingerprint prefix>`, not one per repository. That account gets every grant the key
    had: `REPO_READ` or `REPO_WRITE` per repository, `PROJECT_READ` or `PROJECT_WRITE` per project. A key used on 40
    repositories is one account with 40 grants.
  - **A key that is both a user's key and an access key** stays the user's key. The access grants are not given to
    the user, because that would widen a person's rights. They are listed in the report, so an admin can create a new
    deploy key.
  - **A key below `git.ssh.minRSABits`**, or of a type not accepted, is skipped and reported.
- **Where it runs.** The importer runs on main pods, which talk to Bitbucket; project pods never do. The git binary
  has no HTTP transport (`NO_CURL`), so the fetch is Go code reusing the pkt-line handling of Stashyard's own
  smart-HTTP server. The chart's NetworkPolicy for main pods gains an egress rule to `git.import.egressCIDRs` (and
  DNS) when set; installs that restrict egress otherwise must allow the source.
- **Talking to the source safely.**
  - The source URL is the admin's, so a private address is allowed for it. Every request, redirect and link the
    importer follows must stay on that scheme, host and port. Anything else, such as a redirect or a clone link
    pointing elsewhere, is refused through the existing SSRF guard (`remote.CheckRedirectHop` and
    `remote.CheckPublicHost`, `internal/remote/hosts.go`), so a Bitbucket answer cannot point the importer at
    another internal service.
  - `429` and `503` answers are honoured: the importer waits for `Retry-After` (capped at 5 minutes), or backs off
    exponentially from 1 s, and limits itself to `git.import.rate` (default 10 requests/s) per run.
- **Cutover.** A run can be repeated. Later runs import only what changed since the cursor: pull requests by
  `updatedDate`, refs by comparing them. The documented cutover is:
  1. run once;
  2. set the Bitbucket repositories read-only (archive them, `PUT {R}` with `archived: true`);
  3. run again;
  4. switch DNS or clone URLs.
- **Every run writes a report:** counts, placeholder users, unmapped settings, secrets to re-enter and
  `devsensei.yaml` lines not converted.
- **The importer only reads from Bitbucket.** The one exception is archiving, which it does only when asked
  (`--archive-source`).
