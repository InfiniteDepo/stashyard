---
title: "0018. Cross-site replication: a pull feed from a single home per repository"
description: "ADR 0018: Stashyard replicates local repositories between sites through a pull feed from a single home per repository, with epochs, fencing and promotion."
---
# 0018. Cross-site replication: a pull feed from a single home per repository

- Status: accepted
- Date: 2026-12-14

## Context

Several Stashyard clusters, each with its own PostgreSQL and storage, may serve one organization: a second site
for disaster recovery, or sites close to their users. Requirements §15 lists replication between clusters as later
work; this record sets how it is built. Replication must keep the guarantees one cluster gives: artifacts are
verified and never half-written (§1.2), nodes stay stateless (§1.3), secrets are never stored in plaintext (§1.4),
background work survives node loss (§5, ADR 0006), access is permissioned and audited (§7), and upgrades are
rolling (§10).

The goals of the first version (goals, not service levels; they move to the requirements only once confirmed
there):

- **RPO:** a replica's metadata lags its home by under a minute in normal operation; blobs follow as fast as the
  link allows.
- **RTO:** a replica is promoted by hand, following a runbook, within minutes.
- **Sites:** 2 to N sites, each repository with exactly one home.
- **Out of scope:** air-gapped sites (a later export and import bundle).

## Decision

- **A single writer per repository.** Each replicated repository has a *home* site, the only one that accepts writes
  to it; its replicas at other sites are read-only. Different repositories may have different homes, so every site
  can take writes, but never two sites to one repository: mutable state (tags, dist-tags, generated metadata)
  never conflicts.
- **Replicas pull.** A home keeps one feed however many replicas read it. Each replica owns its cursor, rate and
  backfill, and needs only outbound access to the home. Replication works at the artifact layer, which every
  format keeps its state in, so it needs no work per format. Remote repositories are not the means: they are lazy,
  carry no deletes, and cache metadata with a lifetime.
- **The feed.** An `artifact.Hook`, beside exports (ADR 0016) and webhooks, writes a `replication_feed` row in the
  transaction that commits each upload, overwrite or deletion, for local repositories that enable
  `local.replication` and are at their home. Legal holds, properties, metadata, repository definition changes and
  repository deletions write theirs in their own transactions. The row records the repository's stable `uid`
  (names are reused after a delete and a re-create), its epoch, and the peers it grants. A change and its row
  commit or roll back together.
- **A gap-free sequence.** Row ids follow insert order, not commit order: a reader paging by id would skip a row
  whose transaction commits late. A sequencer that runs on one node, chosen by an advisory lock (ADR 0006), stamps
  each committed row with the next `seq` under a counter row lock, in batches that commit with the counter. A row
  that commits late gets a seq above everything stamped before, so a reader never finds a new row below its cursor.
  Replicas page by seq. The sequencer's transactions are fenced by its lock.
- **The feed's identity.** The feed's state (its id and last seq) lives in the database, so a restore from a
  backup, or a failover to a standby that had not received every commit, brings back an older last seq with the
  same id: the seqs after it would be handed out again, for other changes, and a peer's cursor would silently skip
  them. The sequencer therefore records the PostgreSQL server the feed runs on (the system identifier, the WAL
  timeline and the database's OID) and checks it whenever it takes the lead, which follows every start and every
  failover (the lock is lost with the session). On a server that does not match, it starts a new feed id and drops
  every peer cursor, so every peer resyncs from a snapshot. A failover that lost nothing costs the same resync: the
  server cannot tell. Parts the database role cannot read (`pg_control_system()` is restricted on some managed
  services) are not compared, and the node logs a warning and reports a metric.

  Not detected yet: a restore that keeps the system identifier, the timeline and the OIDs, such as a storage or
  volume snapshot of the database server, a restore into the same cluster, or a logical dump restored into the same
  database. The peer's side catches these: with each feed request a peer sends the seq of the last event it applied
  and its fingerprint (the first 16 bytes of the SHA-256 of its path, and its digest), and the home answers `410
  cursor_mismatch` when it holds another event at that seq. A restore that brings back exactly that event and differs
  only after it is left to the reconcile.
  A planned PostgreSQL switchover promotes a standby onto a new timeline, so it restarts the feed like a failover:
  every peer re-snapshots every repository it follows, which lists every artifact again (one record each, paged)
  but copies no blob it already holds; the cost grows with the number of artifacts, not their size (about 2,000
  pages for a million artifacts). Carrying the feed id across a switchover that lost nothing (the old timeline's
  last LSN at or below the new timeline's fork point) would avoid it, but the fork point and the old timeline's end
  are not readable through every managed service's restrictions, and a wrong answer would skip changes silently:
  left as future work. Snapshot pages carry the feed id the peer started from, and the home answers `410
  feed_changed` to a page of another feed, so a backfill under way when the feed restarts stops at once instead of
  finishing against the old feed and snapshotting again.
- **Events are hints.** A replica fetches the home's current record for the path an event names and converges to
  it: delivery is at least once, and applying is idempotent. Every blob is verified against its digest and size.
- **The protocol.** `/api/replication/v1`, versioned by its path and a `Stashyard-Replication-Protocol` header.
  Every answer carries the feed's id and epoch, so a peer can tell another feed, or a fenced home, from the one it
  followed. It serves the granted repositories, a repository's feed paged by seq
  and filtered by include and exclude globs, the current record of a path, a snapshot paged by path with the
  head it starts from, and blobs by digest with ranges.
- **Cursors and retention.** A peer follows a repository's feed from a cursor, which it gets by starting a snapshot
  of the repository while the repository grants it, and loses in the same transaction as the grant: replication
  turned off, the peer removed from `local.replication.peers`, or the peer deleted. Changes made while a peer has no
  access are not in its feed, so a peer without a cursor is sent to a snapshot (`410 snapshot_required`) and never
  takes up an old cursor across that gap. The change that turns replication off is in the feed too. A replica
  reports the cursor it has applied on each pull; the cursor only moves up. A row is deleted once every cursor of
  its repository has read it, or once it is older than `replication.feedRetention` (7 days by default); either
  raises the floor of the repository's cursors to the highest seq deleted, and a cursor below the floor gets `410
  cursor_expired` and resyncs from a snapshot, with a metric and an alert. A lower cursor whose rows are all still
  kept is served. Changes are never skipped silently.
- **Peer keys.** A peer site authenticates with a replication key (`syr_`), made by an administrator for a peer and
  stored as a hash. It reads only the replication API, and only the repositories whose `local.replication.peers`
  name its peer; it is no credential anywhere else, and the replication API takes no other credential. Its use and
  refusals are audited. A replica pins the home's TLS certificate if configured, can present a client certificate
  for mTLS, and never follows redirects. The key a replica keeps is sealed with its master key and rewrapped like
  other secrets.
- **Link keys.** The few sealed values that must replicate (format signing keys and seeds) cross sites without either
  site learning the other's master key, and without the replication key, a bearer credential sent on every request,
  being their protection. The home makes a random 32-byte link key when a peer is created and shows it once; the
  operator enters it at the replica (API, CLI or config-as-code from a file or a Key Vault reference). Each site
  stores it sealed with its master key (`replication_peers.sealed_link_key`), rewrapped like other secrets, and it
  never crosses the wire. Purpose-specific subkeys derive from it with HKDF-SHA256: values are sealed with the
  subkey of info `stashyard/replication/v1/seal`, salted with the home's feed id, under AES-256-GCM with a random
  nonce and additional data binding the repository's uid, the value's kind and path, the feed's epoch, and the
  identity the replica takes with it (the home's repository id, name, format and creation time), so a value cannot
  be replayed into another repository, slot, feed or epoch, nor served with another identity. Rotation keeps a next key
  (`sealed_next_link_key`) beside the current one: the home seals with the current key until the rotation is
  finished, and a replica tries the current key, then the next, making the next one current once it is the one
  that opens. A replica holding no fitting key stalls with an alert. Creations, rotations and finishes are audited.
- **What replicates.** Blobs, artifact rows with their metadata, properties and legal holds, sealed format files,
  and the repository fields that shape serving (shown read-only at a replica). Deletions reach a replica's trash,
  so a deletion at the home can be undone at the replica. Signing material is copied so that a replica's signed
  indexes are byte for byte its home's: apt and rpm keys derive from a seed and the repository's id and creation
  time, which the replica stores (sealed) with the home's identity, and a replica takes the dates its indexes carry
  from the home's replicated state instead of writing its own.
- **The replica side.** A repository declares `local.replica: {peer, repository, include, exclude}`. One node pulls,
  chosen by an advisory lock; a replica's row is updated only if unchanged since read, so an admin action is never
  overwritten. Backfill records the head H, pages the snapshot, converges each path, then follows the feed from H.
  Live, it pages the feed by seq, prefetches blobs in parallel and applies in feed order; each blob is ingested
  against the digest and size the home names, resuming with ranges, and content that does not match is never
  committed (it is parked as divergence, counted and alerted on). Changes are applied through the artifact store
  bypassing overwrite rules but not holds: a hold placed at the replica parks the home's change to that path as
  divergence until it is released. User writes and deletes are refused with 403 naming the home; cleanup does not
  run and hard quotas are not enforced, but usage is tracked. A `410` resyncs from a snapshot by itself
  (`replication.autoResync`, on by default) with an audit entry and an alert; other errors back off up to a bound,
  then show the replica as stalled. A periodic reconcile compares the replica with the snapshot and repairs what a
  missed feed row would leave behind. The replica checks its home's info at most once a minute and shows, and alerts
  on, home nodes that do not write the feed.
- **What does not.** Permissions, vulnerability policy and exceptions, cleanup, quotas, export targets, webhooks,
  secrets and the audit log stay per site: config-as-code declares the same settings at every site. Users, groups
  and **API keys are not replicated**: a CI key made at one site does not work at another. The workaround is the
  same service account declared at each site and a CI key per site; key replication is a later design (it needs
  keys that are hashed, so a replica cannot re-derive them, to be replicated as hashes with their scopes, and
  revocations to reach every site before a key could be used there).
- **No automated failover.** Promotion is manual, by an administrator, audited, through the API, the CLI or the
  portal; a runbook (`docs/replication-runbook.md`) gives the procedures.
- **Epochs are per repository.** `repositories.replication_epoch` at the home is sent with every answer about the
  repository (`RepositoryRef.epoch`, on snapshot pages and feed pages). The feed's own epoch
  (`replication_feed_state.epoch`, the `Stashyard-Replication-Epoch` header) is reserved: a site homes many
  repositories, and moving one home must not fence the others. A replica stores the highest epoch it has seen
  (`replication_replicas.home_epoch`) and refuses, as `diverged`, a home that presents a lower one; it sends the
  epoch with its requests, and a home that holds the repository at a lower epoch answers `409 epoch_superseded`.
- **The fence.** Fencing raises the epoch by one and stamps `replication_fenced_at`; the feed row written in the
  same transaction marks the fence's seq, which the home serves (`fencedSeq`). Writes are refused at the door (403)
  and, race-free, in the transaction that would commit them: the feed hook share-locks the repository row and
  refuses a fenced one, so a write that read a stale repository cache cannot commit after the fence. A fence is
  undone only with an explicit force, and never once a peer confirmed its promotion (two writable sites).
- **Promotion.** Without force, the replica asks the home's feed from its cursor: the home must be fenced, the
  replica live with its cursor at or past the fence's seq, and no event left; that request also acknowledges the
  cursor, so a later demotion finds nothing unacknowledged. With force (the home is lost), nothing is checked and
  the result warns. Either way the epoch becomes one above every epoch seen (its own and the home's), the
  repository turns into a home that grants its old home as a peer, and the change is audited.
- **Telling the old home, in two phases.** Without force, the promoting site tells the home, fenced, the epoch it is
  about to take before it commits (`promotion=pending` on a feed request; the home records it as pending and is not
  unfenced meanwhile), and confirms it once committed (`promotion=confirm`; only then does the home record
  `replication_superseded_epoch`, which no unfence overrides). A promotion that fails after the first phase is
  cancelled at the home (`promotion=cancel`) and answers 409. A confirmation that does not get through is retried by
  the promoting site's puller, and shown in its status. A pending promotion never confirmed or cancelled (the
  promoting site was lost) is cancelled by an administrator at the home, naming its epoch, once it is older than a
  timeout (5 minutes): recording supersession at the first phase instead would leave the home fenced for good after
  a promotion that failed. The home takes tells only from the peer it was fenced for (`fence -peer`,
  `replication_fenced_for`), while fenced, and audits each, refusals included: any peer granted the repository (a
  read-only third site) can send an epoch, and a higher epoch on an ordinary request is refused but not recorded.
- **Demotion and divergence.** The old home is fenced, then turned into a replica of the new home by
  `demote -peer`, which lists every feed row after the seq the new home's cursor acknowledged as `unreplicated`
  divergence (path and digest), in the same transaction, and drops the peers' cursors. The replica it becomes starts
  from the epoch the new home reports: epochs are counted per site, and the old home's own (raised by fences while it
  was cut off) says nothing of the new home's. A forced demotion that cannot ask the new home takes the epoch the
  administrator gives, else the one the new home confirmed of its promotion, else is refused: no epoch is guessed. Nothing is applied
  automatically: a listed path is parked, keeping the old home's version, until an administrator resolves the entry
  with `home` (converge to the new home), `replica` (keep this version while the home's stays what it was; counted
  as kept, with a gauge) or `discard`. Without a cursor of the new home to compare with, demotion is refused unless
  forced. Divergence is listed, inspected and resolved through the API, the CLI and the portal, audited. An update
  that turns a home of replicas into a replica, or a replica into a home, other than through these operations, is
  refused.
- **A feature gate.** Fencing, promotion and demotion need every live node to report the `replication-fence`
  feature, like turning replication on needs `replication`.
- **Rolling upgrades.** A node of an earlier release writes artifacts without the feed hook, and rewrites a
  repository's definition without `local.replication`, which it does not know, turning replication off. Nodes
  record what their build supports with their heartbeat, and replication cannot be turned on for a repository while
  a live node lacks it. Once on, every node writes the feed; the replica's periodic reconcile (step b) compares
  the replica with the home's snapshot and repairs what a missed row would leave behind.
- **In steps.** (a) the home side: the feed, sequencer, retention, protocol and keys, with every table the later
  steps need in migration 0018; (b) the replica side: peers, the puller, applying, reconciling and status (migration
  0019); (c) promotion, divergence, the portal page, a two-site test stack and the runbook (migration 0020, which
  adds the epochs a replica and a home record, and resolutions).

Alternatives rejected:

- **A push outbox per peer** (the export pattern): the home would track every replica's progress and retries, and
  every replica would need to accept inbound connections from the home.
- **Remote repositories pointing at another Stashyard:** lazy, without deletes, and needing work in every format.
- **PostgreSQL logical replication with object store replication:** not selective per repository, and it would copy
  users, API keys and secrets sealed with the other site's keys.

## Consequences

- Sites can be added without touching the home's write path: one feed row per change per replicated repository.
- A repository is writable at one site only; moving its home is a promotion. A planned switchover loses no change
  and refuses writes for its duration; a forced one loses, at the new home, what the replica had not applied, which
  the old home keeps and lists when it returns.
- Sites must keep their identity, permissions and policies alike through config-as-code; CI needs a key per site.
- A replica far behind (beyond retention) resyncs from a snapshot, which costs a full listing but never loses a
  change.
- Tests cover feed rows written only for replicated repositories and rolled back with their change, the sequencer
  under concurrent and late commits, one sequencer leader among nodes, retention, feed filtering and paging, and
  the replication key's scope in the authorization matrix. Step (b) adds two sites with their own databases and
  secrets keys: backfill, live changes, deletes to the trash, refused writes, holds parked as divergence, the
  fingerprint check and automatic resync, refused corrupt content, byte-identical signed apk, apt and rpm indexes,
  and link key rotation and loss. Step (c) adds a planned switchover, a forced promotion with the old home's writes
  listed and resolved, a home superseded by a higher epoch, and a
  two-site stack in test/ha with node kills, partitions, retention overrun, promotion and a mixed-version upgrade.
