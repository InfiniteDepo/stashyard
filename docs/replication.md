# Replication (preview)

Cross-site replication copies local repositories from their *home* site to read-only replicas at other Stashyard
sites, each with its own database and storage. The design is in
[ADR 0018](adr/0018-cross-site-replication.md).

!!! warning "Only the home side exists so far"
    This release records changes and serves them to peer sites, but no release yet includes the replica side
    that pulls and applies them. Enabling replication on a repository costs one small feed row per change and
    has no other effect.

## Enable replication on a repository

Replication is set per local repository, in the API, the portal's JSON definition or config-as-code. `peers` names
the peer sites that may replicate it:

```yaml
repositories:
  - name: libs
    format: generic
    kind: local
    local:
      replication: {enabled: true, peers: [dr-west]}
```

Replication can be turned on only once every node runs a release that supports it: during a rolling upgrade from
an earlier release, the request is refused with 409, naming the nodes still on it ([Rolling upgrades](ha.md#rolling-upgrades)).

From then on every upload, overwrite, deletion, legal hold, property or metadata change, and change to the
definition, writes a row to the replication feed in the same transaction. One node at a time, chosen by a database
lock like the other cluster-wide work, numbers the rows in the order they commit.

## Peer sites and their keys

An administrator registers each peer site and makes it a replication key:

```sh
stashyard admin replication create-peer dr-west -description "DR site, west"
stashyard admin replication create-key dr-west -expires-in 365d
stashyard admin replication status
```

The key starts with `syr_` and is shown once; Stashyard stores only its hash. It is accepted only by the
replication API, `/api/replication/v1`, and only for the repositories that name its peer: every other route
refuses it, and the replication API refuses every other credential, administrators' included. Its first use from
an address is recorded in the audit log, and so are refused keys, at most once a minute per address (the entry
counts the refusals since the last one); `stashyard_replication_requests_total{peer=""}` counts every refusal. `stashyard admin replication revoke-key` ends a
key at once.

## Cursors and feed retention

A peer follows each repository's feed from a cursor. It gets one by starting a snapshot of the repository, and
follows the feed from the snapshot's head once it has every page. It loses the cursor when the repository stops
granting it: replication turned off, the peer removed from `peers`, or the peer deleted. Changes made meanwhile are
not in its feed, so if it gets the repository back, the feed answers `410 snapshot_required` and the peer starts
again from a snapshot.

A feed row is deleted once every peer following the repository has read past it, or after
`replication.feedRetention` (7 days by default, [Configuration](configuration.md)). A peer that falls further
behind is told its cursor expired (`410 cursor_expired`) and must resync from a snapshot: changes are never skipped
silently. Watch `stashyard_replication_feed_pruned_total{reason="expired"}` and the other
[replication metrics](observability.md#replication).

## Restores and failovers

The feed's position is kept in the database, so restoring the database from a backup, or failing over to a standby
that had not received every commit, would bring back an older position, and changes after it would be numbered
again. The node that runs the sequencer therefore checks, whenever it takes over (at start, and after every
failover), that the database server is the one the feed ran on: the server's system identifier, its WAL timeline
and the database's OID. If not, it starts a new feed and every peer resyncs from a snapshot, which copies no blob
twice but lists every artifact again. A failover counts even when nothing was lost.

The check needs the database role to call `pg_control_system()` and `pg_walfile_name()`. PostgreSQL allows every
role by default; a managed service may restrict them, in which case grant the role `pg_monitor`. Without them the
node logs a warning, reports `stashyard_replication_feed_identity_unverified` = 1, and checks the database's OID
only.

A restore that keeps the system identifier, the timeline and the OIDs is not detected yet: a storage or volume
snapshot of the database server, a restore into the same cluster, or a logical dump restored into the same database
(`pg_restore --clean`). After one, delete and create each peer again, which makes it resync. A later release adds a
check from the peer's side, which sends a fingerprint of the last change it applied.

A planned switchover to a standby counts as a failover too: the standby is promoted onto a new WAL timeline, so the
feed restarts and every peer re-snapshots every repository it follows. A snapshot lists every artifact again (one
record each, a page at a time) but copies no blob the peer already holds, so it costs time in proportion to the
number of artifacts, not their size; plan switchovers with that in mind.

## What is not replicated

Users, groups and API keys, permissions, vulnerability policy and exceptions, cleanup policies, quotas, export
targets, webhooks and the audit log stay per site. Declare them alike at every site with
[config-as-code](config-as-code.md). In particular, a CI key made at one site does not work at another: declare
the same service account at each site and give CI a key per site.
