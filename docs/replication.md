---
title: "Replication"
description: "Cross-site replication in Stashyard: local repositories copied from a home site to read-only replicas, with promotion, failover, divergence and key rotation."
---
# Replication

Stashyard is a free, Apache-2.0, self-hosted universal artifact repository, and cross-site replication is part of
its open source build. Each replicated local repository has one home site that takes writes; replicas at other sites
pull its changes, serve them read-only, and can be promoted if the home is lost.

Cross-site replication copies local repositories from their *home* site to read-only replicas at other Stashyard
sites, each with its own database and storage. A replica can be promoted to be the home, in a planned switchover or
after its home site is lost, and the old home then follows the new one. The design is in
[ADR 0018](adr/0018-cross-site-replication.md); the step-by-step procedures are in the
[runbook](replication-runbook.md). Administrators manage it in the portal under **System → Replication**, with the
CLI (`stashyard admin replication`) or the API (`/api/v1/replication`).

## Enable replication on a repository

Replication is set per local repository, in the API, the portal's JSON definition, config-as-code or the
[Terraform provider](terraform-provider.md). `peers` names the peer sites that may replicate it:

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

At the home, an administrator registers each peer site and makes it a replication key:

```sh
stashyard admin replication create-peer dr-west -description "DR site, west"   # prints the link key once
stashyard admin replication create-key dr-west -expires-in 365d                # prints the key once
stashyard admin replication status
```

The key starts with `syr_` and is shown once; Stashyard stores only its hash. It is accepted only by the
replication API, `/api/replication/v1`, and only for the repositories that name its peer: every other route
refuses it, and the replication API refuses every other credential, administrators' included. Its first use from
an address is recorded in the audit log, and so are refused keys, at most once a minute per address (the entry
counts the refusals since the last one); `stashyard_replication_requests_total{peer=""}` counts every refusal. `stashyard admin replication revoke-key` ends a
key at once.

Creating the peer also makes its **link key**, shown once with the peer: 32 random bytes in base64. Give it, with
the replication key, to the peer site's administrator over a channel you trust. The link key carries the
repositories' signing keys between sites (see [Signing keys](#signing-keys)); it is never sent over the network.

## Replicate a repository from its home

At the replica site, register the home as a peer with its URL, the replication key it made for this site, and the
link key it showed, then declare a local repository as a replica of the home's repository:

```sh
stashyard admin replication create-peer hq -peer-url https://registry.example.org \
  -key-file hq-replication-key -link-key-file hq-link-key
stashyard admin replication get-peer hq
```

```yaml
repositories:
  - name: libs-release            # this site's name; the home's may differ
    format: generic
    kind: local
    local:
      replica:
        peer: hq
        repository: libs-release  # the repository at the home; default: the same name
        include: []               # path patterns to replicate; default: everything
        exclude: ["nightly/**"]   # path patterns left out
```

Both can be declared with [config-as-code](config-as-code.md) (`replicationPeers`, with the keys in files or Key
Vault references). The URL must be `https` (`replication.allowInsecureHTTP` allows `http`, for tests only).
Redirects are never followed. If the home requires mutual TLS, set `replication.clientCertFile` and
`replication.clientKeyFile`.

The home's certificate is always verified, its chain and its host name, against the system's roots by default.
For a home whose certificate a private CA issued, give that CA's certificate with `-ca-cert-file` (`caCert`); for a
self-signed home, give the home's own certificate. Either way the certificate must name the host of the URL as a
subject alternative name (a DNS name, or an IP address for a URL by address): the common name is not enough. A
self-signed certificate for a home could be made with

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
  -keyout home.key -out home.crt -subj "/CN=registry.example.org" \
  -addext "subjectAltName=DNS:registry.example.org,IP:192.0.2.10"
```

`-cert-sha256` pins, in addition, the exact certificate the home must present: the SHA-256 of its DER encoding, in
hex, as `openssl x509 -noout -fingerprint -sha256` prints it. The pin and the PEM are checked when the peer is saved;
a malformed one is refused there.

One node at a time pulls (chosen by a database lock like the sequencer). For each replica it:

1. **Backfills**: notes the home's head, copies the home's snapshot page by page, then follows the feed from that
   head. Blobs the replica already holds are not downloaded again.
2. **Follows the feed** by seq. Events are hints: for each path it fetches the home's current record and makes the
   replica match it, so a change seen twice is applied once. Pages are applied in feed order; their blobs are
   downloaded ahead, `replication.prefetch` at a time. Every blob is checked against the digest and size the home
   names before it is stored, and an interrupted download resumes with a range request. Content that does not
   match is never stored: the change is listed as divergence (`digest_mismatch`) and counted in
   `stashyard_replication_digest_mismatch_total`, and the next retry downloads it again.
3. **Reconciles** every `replication.reconcileInterval` (6 hours by default): it compares the replica with the
   home's snapshot and repairs what differs, such as a change a node of an earlier release committed at the home
   without writing the feed.

Deletions at the home move the replica's artifact to its trash (for `replication.trashRetention`, 30 days by
default), so a deletion can be undone at the replica. The repository's definition fields that shape serving
(description, overwrite rules, maximum upload size, version policy, distribution) are copied from the home, and
only replication changes them: an update of the replica through the API or config as code keeps the copied values
whatever it sets, so a declared replica needs none of them and never undoes the copy.

A replica is read-only. Uploads, overwrites, deletions and property changes are refused with `403`, naming
the home site and repository to write to instead; restoring from its trash is refused too. Cleanup policies do not
run on a replica: the home's cleanup deletes there too. Hard quotas are not enforced on a replica (it must hold
what its home holds), but its usage is tracked and soft-quota warnings still apply. A replica stays one: an update
that removes `local.replica` is refused with 409; turning it into the home of its repository is a
[promotion](#promotion).

### Holds at a replica

A legal hold placed at a replica is the replica's own. While it is in place, the home's changes to that path
(overwrites, deletions, a released hold) are not applied: each is listed as divergence (`held`), and the feed goes
on past it. When the hold is released the replica applies the home's current state of the path on its next retry
(`stashyard admin replication retry <repository>`, or by itself within a minute). The replica checks for its own
hold as it applies each change, so a hold placed while a change is being applied is never lost.

Holds placed at the home replicate like any other change, and only the home releases them: releasing one at the
replica is refused with `409`. A hold placed at the replica on an artifact the home holds too is the replica's as
well, and releasing it there leaves the home's hold in place, restored at the next retry.

### Status and actions

```sh
stashyard admin replication replicas
stashyard admin replication get-replica libs-release
stashyard admin replication resync libs-release   # copy the home's snapshot again, then follow on
stashyard admin replication retry libs-release    # retry a stalled replica, and parked changes, now
stashyard admin replication pause libs-release    # and resume
```

A replica's state is `backfill`, `live`, `stalled` (pulls keep failing; they are retried with backoff up to
`replication.maxBackoff`, and the state shows after `replication.stallAfter` failures in a row), `diverged` (it
cannot follow without a resync) or `paused`. A cut link to the home shows as the replica's last error within
4 x `replication.peerTimeout` + `replication.pullInterval` (2m2s by default): each connection, and each wait for
an answer's headers, times out after `peerTimeout` (30s), a document request in flight after twice that; a request
that timed out is followed by a probe of the home's `/info` (within `peerTimeout`), and if the home does not answer
that either, the puller records the same failure for that home's other replicas in the round instead of waiting out
a timeout for each (one slow repository fails only its own replica); the next round's first request then fails to
connect. The state turns `stalled` after `stallAfter` failures. The bound is per home: the puller pulls one replica
at a time, so with several homes cut off at once their timeouts add up. Confirming and settling promotions
([Promotion](#promotion)) run beside the pulls, and do not delay them. The status shows its cursor, the home's head, its lag (changes not
applied yet, and the age of the oldest), the last error, open divergence, the paths whose replica version is
[kept](#divergence), the home's epoch and fence, whether it can be promoted, and warnings about the home, such as
nodes there whose build does not write the feed. Each action is audited. Alert on the
[replica metrics](observability.md#replication): lag, the stalled and diverged states, the time since the home last
answered, the home's nodes without the feed, digest mismatches, resyncs and link key failures.

### Resyncs

The home refuses a replica's cursor with `410` when it can no longer serve the changes after it: the cursor
expired (the replica fell behind `replication.feedRetention`), the home's feed restarted (a restore or failover,
`feed_changed`), the home holds another event at the replica's last seq (`cursor_mismatch`, see below), or the
repository was deleted and created again. The replica then starts again from a snapshot by itself, with an audit
entry (`replication.resync`) and `stashyard_replication_resyncs_total`. With `replication.autoResync: false` it stops
as `diverged` instead, until an administrator resyncs it. Other errors are retried with backoff.

## Promotion

Each replicated repository has an **epoch**, a number kept with the repository at its home and sent with every
answer of the replication API. Fencing the home raises it by one, promoting a replica raises it above every epoch
seen, and a replica refuses a home whose epoch is lower than one it has seen: a site that was replaced as the home
can never feed changes to a replica again, even if it comes back writable. Every epoch is per repository; the epoch
in every answer's header (`Stashyard-Replication-Epoch`, the feed's) is reserved and plays no part in fencing.

Promotion needs every node of both sites to run a release that supports it (the `replication-fence` feature): a
fence or promotion is refused with 409, naming the nodes still on an earlier release, until they are upgraded.

### Planned switchover

```sh
# at the home: stop writes; the epoch goes up and the repository turns read-only (uploads get 403);
# -peer names the site to promote, if the repository grants several
stashyard admin replication fence libs-release -peer dr-west
# at the replica: wait until it is promotable (it applied every change up to the fence), then promote it
stashyard admin replication get-replica libs-release
stashyard admin replication promote libs-release
```

A fenced home refuses writes in the transaction that would commit them, so no write lands after the fence, even on
a node that has not noticed it yet. Its definition cannot be changed, nor the repository deleted, until it is unfenced or
demoted (409). A home of replicas is turned into a replica only by demoting it, never by updating its definition. A replica is promotable once it is live, has applied the feed up to the row the
fence wrote, and the home has nothing after it; `promote` checks this with the home again before it promotes, and
refuses with 409 otherwise. It tells the home of the promotion in two phases; the home takes these tells only from the peer it was fenced for
(`fencedFor`), while fenced, and audits each, refusals included: another site granted the repository cannot make it
pending or superseded. Before it commits, it tells the home
the epoch it is about to take, which the home records as pending (`pending` in its status): the home is not unfenced
while it is pending. Once the promotion has committed, it confirms it, and only then does the home record that it was
superseded (`supersededEpoch`): from then on it refuses to be unfenced, even with `-force`, so the two sites never
both accept writes. If the home cannot be told, the promotion is refused; try again. If the promotion fails after the
home was told, it cancels the pending promotion there and answers 409 saying so; if the confirmation does not reach
the home, the new home keeps retrying and shows it in its status (`tell`), and the old home stays fenced meanwhile.
Promotion turns the replica into the home of its repository: it accepts writes, writes the feed, and grants its old
home (or the peers given with `-peers`) as a peer.

The old home then becomes a replica of the new one. Pair the sites the other way (at the new home, a replication key
for the old home's peer; at the old home, the new home's URL and that key on its peer), then at the old home:

```sh
stashyard admin replication demote libs-release -peer dr-west
```

Demotion lists every write of the old home that the new home never acknowledged as divergence (`unreplicated`), and
every artifact the new home never held as the old home had it while it was a replica: paths outside the include and
exclude patterns it replicated with, paths whose changes it had parked (behind a hold placed there, a release, or
content that did not verify), and paths where an administrator had kept its own version over the old home's
(resolved as `replica`). After a planned switchover of a replica that replicated everything and parked nothing,
there is none. The old home's own replicas at other sites must then be pointed at the new home
(update their `local.replica.peer`), as the old one no longer writes the feed for them.

### Forced promotion

When the home site is lost, promote with `-force`. The replica becomes the home with what it has applied; its status
before showed how far behind it was (lag, events and age). Changes the old home made after that are not lost at the
old home, but they are not at the new home either.

When the old home comes back, it is still a writable home of the repository at its own, now lower, epoch. Keep its
clients away (DNS, load balancer) and fence it at once, then demote it as above. Demotion lists every write it made
after the last change the new home acknowledged, the writes it made after the promotion included, as `unreplicated`
divergence, path and digest. None of them is applied or overwritten automatically: each path keeps the old home's
version until an administrator resolves it. A replica that has seen the repository at the new epoch refuses the old
home and stops as `diverged`; the old home answers it with 409 and logs a warning, but records nothing (only a
confirmed promotion does). Replicas of third sites still pointed at the old home have not
seen it and would follow the old home's writes: point them at the new home first.

A fenced home can be made writable again with `stashyard admin replication unfence <repository> -force`, for a fence
made by mistake. It is refused once a peer has confirmed a promotion: a replica was promoted in its place, and
unfencing would make two writable sites. While a promotion is pending (told,
neither confirmed nor cancelled: the promoting site was lost or cannot reach the home), it is refused unless
`-cancel-pending <epoch>` names it, and only once it is 5 minutes old; check first that the peer did not promote
([runbook](replication-runbook.md#a-promotion-left-pending)).

## Divergence

Divergence lists what a replica did not apply from its home, and why:

| Reason | Meaning |
| --- | --- |
| `held` | A change of the home not applied because of a legal hold placed at the replica |
| `local_hold` | The hold itself, placed at the replica |
| `local_hold_released` | The hold was released; the path is compared with the home again |
| `in_release` | A change not applied because a release or build at the replica pins the artifact |
| `digest_mismatch` | Content from the home that did not match its digest or size; never stored |
| `unreplicated` | A write of an old home that the new home never had, listed when it was demoted |
| `recheck` | The home's version was taken for a path; the replica converges it |

```sh
stashyard admin replication divergence -repository libs-release            # open entries
stashyard admin replication get-divergence 42                              # with the replica's current digest
stashyard admin replication resolve 42 home|replica|discard
```

- **home** takes the home's version: the replica converges the path at once. While a legal hold placed at the
  replica holds the path, it is refused for every entry but the hold's own (`local_hold`): resolving that one
  releases the hold, audited as a release (`artifact.release`), and is the only way to resolve it.
- **replica** keeps the replica's version: the path is left as it is while the home holds what it held when the
  entry was resolved, and counted as *kept* (`-status kept`, the status's `keptPaths`,
  `stashyard_replication_kept_paths`). The next change of the path at the home converges it as usual. To make the
  replica's version the home's for good, download it at the replica and upload it at the home. For an `unreplicated` entry
  it is refused (409) until the replica has compared the path with its new home (its next pull after the demotion).
- **discard** closes the entry and changes nothing now: the path follows its home from the next change there, or
  the next reconcile. For an `unreplicated` entry that means the path is no longer parked: the old home's write is
  replaced by the new home's version (or moved to the trash, if the new home has none) when the new home next
  changes the path, or at the next reconcile.

Every resolution is audited (`replication.divergence.resolve`) and an entry is resolved once. Alert on
`stashyard_replication_divergence_open`.

## Signing keys

apt, rpm and apk repositories sign their indexes with keys each site keeps sealed with its own secrets key. A replica
copies its home's signing material, so its indexes are signed with the same keys and are byte for byte the
home's: clients need to trust one key, whichever site they use. The material crosses sites sealed with AES-256-GCM
under a key derived (HKDF-SHA256) from the pair's link key and the home's feed id, and bound to the repository, the
value's place, the feed's epoch and the repository's identity at the home (its id, name, format and creation time,
which keys and their creation times derive from), so it cannot be replayed into another repository or feed, nor
served with another identity. The replica seals it
again with its own secrets key. Neither site learns the other's secrets key, and the link key itself never crosses
the network.

Each site stores the link key sealed with its secrets key, and `stashyard admin rewrap` re-wraps it like other
secrets. To rotate it without a gap:

```sh
# at the home: make the next link key (printed once); the home keeps sealing with the current one
stashyard admin replication link-key dr-west
# at each replica site: enter it; the replica opens material with the current key, then the next
stashyard admin replication link-key hq -link-key-file new-link-key
# at the home, once every replica site holds it: seal with the new key
stashyard admin replication finish-link-key dr-west
```

A replica makes the next key its current one by itself once the home seals with it (or with
`finish-link-key hq`). A replica that holds no link key fitting the home's material stalls at once, with the reason
in its status and `stashyard_replication_link_key_failures_total` counting; it goes on once the right key is
entered. Every link key creation, rotation and finish is audited; the key is never logged or returned except once,
when made.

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

A restore that keeps the system identifier, the timeline and the OIDs is not detected by the sequencer: a storage or
volume snapshot of the database server, a restore into the same cluster, or a logical dump restored into the same
database (`pg_restore --clean`). Replicas catch it instead: with every feed request a replica sends the seq of the
last change it applied and a fingerprint of it (a hash of its path, and its digest). If the home holds another
change at that seq, which a restore that handed the seq out again would cause, it answers `410 cursor_mismatch` and
the replica resyncs. A restore that brings back exactly the change a replica last applied, and differs only after
it, still goes unnoticed until the next reconcile repairs the difference.

A planned switchover to a standby counts as a failover too: the standby is promoted onto a new WAL timeline, so the
feed restarts and every peer re-snapshots every repository it follows. A snapshot lists every artifact again (one
record each, a page at a time) but copies no blob the peer already holds, so it costs time in proportion to the
number of artifacts, not their size; plan switchovers with that in mind. For a repository of a million artifacts
that is about 2,000 snapshot pages per replica: minutes, during which the replica serves what it held and is behind
by the changes since. Carrying the feed across a switchover that lost nothing (the old timeline ending at or before
the point the new one forked) would avoid it; it is not done yet, as proving that point from the database alone is
not reliable on every managed service.

## What is not replicated

Users, groups and API keys, permissions, vulnerability policy and exceptions, cleanup policies, quotas, export
targets, webhooks and the audit log stay per site. Declare them alike at every site with
[config-as-code](config-as-code.md). In particular, a CI key made at one site does not work at another: declare
the same service account at each site and give CI a key per site.
