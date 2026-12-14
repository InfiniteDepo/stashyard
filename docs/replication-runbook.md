---
title: "Replication runbook"
description: "Step-by-step Stashyard replication procedures: pair two sites, watch replicas, run a planned switchover, fail over after losing a site and resolve divergence."
---
# Replication runbook

Step-by-step procedures for running [cross-site replication](replication.md): pairing sites, watching replicas, a
planned switchover, a failover after a site is lost, and resolving what diverged. The examples use two sites:

- **hq**, `https://registry.example.org`, the home of the repository `libs-release`;
- **dr-west**, `https://dr.registry.example.org`, which replicates it.

Each site names the other as a peer: at hq the peer `dr-west`, at dr-west the peer `hq`. Every command runs as an
administrator of the site named before it (`stashyard admin` with that site's URL and an administrator's key), and
every action is audited at that site (`replication.*` actions in `stashyard admin audit`). The portal shows the same
under **System → Replication**.

Before you start, every node of both sites must run the same release, one that supports promotion: fences and
promotions are refused with 409, naming the nodes on an earlier release, until they are upgraded
([Rolling upgrades](ha.md#rolling-upgrades)).

## Pair two sites

1. At **hq**, register the peer and make its key. Both secrets are printed once:

    ```sh
    stashyard admin replication create-peer dr-west -description "DR site, west"   # prints the link key
    stashyard admin replication create-key dr-west -expires-in 365d                # prints the replication key
    ```

2. Hand the link key and the replication key to dr-west's administrator over a channel you trust (not a ticket or
   a chat that keeps history).

3. At **dr-west**, register hq with its URL and both keys, read from files, and remove the files:

    ```sh
    stashyard admin replication create-peer hq -peer-url https://registry.example.org \
      -key-file hq-replication-key -link-key-file hq-link-key
    stashyard admin replication get-peer hq
    ```

    For a home whose certificate a private CA issued, add `-ca-cert-file`; to pin the exact certificate, add
    `-cert-sha256` ([Replicate a repository from its home](replication.md#replicate-a-repository-from-its-home)).

4. At **hq**, let dr-west replicate the repository (`local.replication: {enabled: true, peers: [dr-west]}`), and at
   **dr-west** declare the replica (`local.replica: {peer: hq, repository: libs-release}`), both preferably with
   [config-as-code](config-as-code.md).

5. At **dr-west**, watch the backfill finish:

    ```sh
    stashyard admin replication get-replica libs-release   # state: backfill, then live
    ```

For a switchover later, pair the sites the other way now as well, so that hq can follow dr-west the day dr-west
is the home: at dr-west make a key for its peer `hq` (`create-key hq`), and at hq give its peer `dr-west` the URL
and that key (`update-peer dr-west -peer-url https://dr.registry.example.org -key-file dr-replication-key`). The link
key stays the one hq made: both sites already hold it.

## Watch replicas

Alert on the [replication metrics](observability.md#replication). The ones that need a person:

A cut link shows within 4 x `replication.peerTimeout` + `replication.pullInterval` (2m2s by default) as each
replica's last error (`get-replica`), and as `stalled` after `replication.stallAfter` failures in a row: set alert
windows longer than that, and lower `peerTimeout` if the link answers fast and you need to know sooner. The bound is
per home site: with several homes cut off at once, their timeouts add up, as the puller pulls one replica at a time.

| Alert | What to do |
| --- | --- |
| `stashyard_replication_lag_seconds` above 10 minutes | Check the link and the home's load; `get-replica` shows the last error. |
| `stashyard_replication_replica_state{state="stalled"}` | Read the last error in `get-replica`. A link key failure: enter the right key ([Rotate keys](#rotate-keys)). A refused key: make a new one at the home. Then `retry`. |
| `stashyard_replication_replica_state{state="diverged"}` | With `replication.autoResync: false`, the home asked for a resync: `resync` it. With the error naming an epoch, the home was replaced: see [After a failover](#when-the-old-home-comes-back). |
| `stashyard_replication_divergence_open` above 0 | [Resolve divergence](#resolve-divergence). |
| `stashyard_replication_home_nodes_without_feed` above 0 | Finish the home's rolling upgrade; the reconcile repairs what those nodes wrote. |
| Any increase of `stashyard_replication_resyncs_total` | Expected after a database restore or failover at the home; otherwise check `replication.feedRetention` against the replica's longest outage. |

```sh
stashyard admin replication replicas                 # every replica here, its state and lag
stashyard admin replication retry libs-release       # retry now instead of waiting for the backoff
stashyard admin replication resync libs-release      # copy the home's snapshot again (no blob twice)
stashyard admin replication pause libs-release       # and resume, e.g. during maintenance of the link
```

## Planned switchover

Moves the home of `libs-release` from hq to dr-west without losing a change. Writes to the repository are refused
from step 1 until step 4, typically a few minutes; reads go on at both sites.

1. At **hq**, fence the repository. Its epoch goes up by one and every write to it at hq is refused (403) from the
   moment the command returns, on every node:

    ```sh
    stashyard admin replication fence libs-release -peer dr-west
    ```

    `-peer` names the site whose replica is promoted (it may be left out if the repository grants only that one):
    hq takes the promotion's tells only from it.

2. At **dr-west**, wait until the replica has applied everything up to the fence:

    ```sh
    stashyard admin replication get-replica libs-release   # promotable: true
    ```

    It becomes promotable once it is live and its cursor reaches the fence. If it does not within a few pulls, read
    its state and last error, and fix that first; at worst, [unfence](#undo-a-fence) hq and try again later.

3. At **dr-west**, promote it. The promotion checks with hq again, and is refused (409) if hq is not fenced or
   dr-west lacks a change; it raises the epoch above hq's:

    ```sh
    stashyard admin replication promote libs-release
    ```

    dr-west now accepts writes to `libs-release` and grants hq as a peer. Point clients and CI at dr-west, with
    their dr-west keys: keys are per site.

    The promotion tells hq it is pending before it commits, and confirms it after: from then on hq cannot be
    unfenced. If it answers 409 after telling hq, or warns that hq could not be told it committed, see
    [a promotion left pending](#a-promotion-left-pending).

4. At **hq**, once the sites are [paired the other way](#pair-two-sites), make the old home a replica of the new
   one:

    ```sh
    stashyard admin replication demote libs-release -peer dr-west
    ```

    The result lists no `unreplicated` paths after a planned switchover. hq then follows dr-west like any replica,
    refusing writes with 403 naming dr-west.

5. Update the declarations in config-as-code at both sites (`local.replica` at hq, `local.replication` at
   dr-west), so that the next apply does not try to undo the switchover: until then it is refused with 409.

6. Replicas of `libs-release` at third sites follow hq, which no longer writes the feed: point each at dr-west
   (`local.replica.peer`), after pairing it with dr-west.

To switch back, run the same steps the other way.

## Failover after a home site is lost

Use this only when hq cannot be fenced: it is down or unreachable, and will not be back soon enough.

1. At **dr-west**, see what the replica holds. The lag is what hq had that dr-west does not, as of the last pull:

    ```sh
    stashyard admin replication get-replica libs-release   # lagEvents, lagSeconds, lastError
    ```

2. Make sure hq cannot take writes for this repository where clients can reach it: take it out of DNS or the load
   balancer if any of it still runs.

3. At **dr-west**, promote with `-force`. The result warns of what to do at hq:

    ```sh
    stashyard admin replication promote libs-release -force
    ```

4. Point clients at dr-west, and third-site replicas at dr-west as in the switchover.

### When the old home comes back

hq does not know it was replaced: it comes back as a writable home at its old epoch. Before letting clients reach
it:

1. At **hq**, fence the repository, so that nothing more is written there:

    ```sh
    stashyard admin replication fence libs-release
    ```

2. Pair the sites the other way if they are not ([Pair two sites](#pair-two-sites)).

3. At **hq**, demote it. Every write hq made that dr-west never acknowledged, before the failover and after it, is
   listed as `unreplicated` divergence with its path and digest; none is applied or overwritten:

    ```sh
    stashyard admin replication demote libs-release -peer dr-west
    ```

    If dr-west never followed hq (it was paired after the failover, or its cursor at hq is gone), the demotion is
    refused, as it cannot tell which writes dr-west lacks; `-force` demotes anyway and lists nothing, so compare the
    two sites by hand first.

    If dr-west cannot be reached from hq at all, `-force` demotes without asking it, but then needs dr-west's epoch
    for the repository, which the replica refuses it below: give it with `-home-epoch` (dr-west's `get-home` shows
    it). Without it, the epoch dr-west confirmed to hq of its promotion is taken; if it never did, the demotion is
    refused. While dr-west can be asked, `-home-epoch` must be the epoch it reports (409 otherwise); one it could
    not check is audited as unverified (`replication.demote`, `homeEpochVerified: false`).

    Read the epoch from dr-west; never guess it high. Too low does no harm: the replica takes dr-west's epoch
    when it answers. Too high does: hq refuses dr-west's real epoch as below the one it has seen (the replica stops
    as `diverged`), and dr-west refuses hq's requests (`epoch_superseded`), so nothing is replicated. To recover,
    promote hq's replica with `-force` (it is writable again: keep clients away), then demote it once more, with
    `-force` but without `-home-epoch`, while dr-west can be asked: its epoch is then read from dr-west.

4. [Resolve the divergence](#resolve-divergence) at hq, then update config-as-code as in the switchover.

A replica that saw the new epoch and is still pointed at hq stops as `diverged`, with an error naming the epochs, and
hq logs a warning naming the peer and the epochs (it records nothing: a peer's epoch is taken only from the peer a
fenced hq was fenced for). That is the signal that a site came back without being demoted.

## Resolve divergence

Divergence is listed at the replica site: here, at hq after its demotion.

```sh
stashyard admin replication divergence -repository libs-release   # open entries: path, reason, digests
stashyard admin replication get-divergence 42                      # one entry, with what the replica holds now
```

For each `unreplicated` path, decide which version wins:

- **The new home's**: `resolve 42 home`. hq converges the path to dr-west's version at once (or deletes it, if dr-west
  has none).
- **The old home's**: download the artifact at hq, upload it at dr-west, then `resolve 42 home` (or wait: the upload
  reaches hq through the feed, and `resolve 42 discard`). Keeping it at hq only, with `resolve 42 replica`, leaves
  the two sites different until the path next changes at dr-west; such paths show as kept (`-status kept`,
  `keptPaths`, `stashyard_replication_kept_paths`). Use it to keep a version while you decide, not for good.
- **Neither matters**: `resolve 42 discard` closes the entry; the path is no longer parked, and hq's version is
  replaced by dr-west's (or moved to the trash, if dr-west has none) when dr-west next changes the path, or at the
  next reconcile.

Holds placed at the replica (`local_hold`) are resolved only by `home`, which releases the hold (audited as
`artifact.release`); while such a hold is in place, `home` is refused for the path's other entries. Every resolution is
audited (`replication.divergence.resolve`).

## Undo a fence

A fence made by mistake, with no replica promoted, is undone at the home:

```sh
stashyard admin replication unfence libs-release -force
```

It is refused (409) once a replica's promotion was confirmed to the home: a replica was promoted in its place, and
unfencing would leave two writable sites. Demote it instead.
While a promotion is pending, see the next section.

## A promotion left pending

A promotion tells the old home it is pending before it commits, and confirms it after. If it fails in between, the
promoting site cancels it at the old home and answers 409, saying so: the old home stays fenced, and you can promote
again, or [unfence](#undo-a-fence) to abort the switchover.

If the promotion's database transaction failed while its COMMIT was under way, whether it committed is not known at
once: the 409 says so, and the promoting site never cancels such a promotion until it knows. Its `get-replica` shows
it as `unsettledPromotion` (the epoch, and why the outcome is not known yet), and the replica cannot be promoted
again meanwhile. The promoting site keeps checking the transaction's status: if it committed, the repository is a
home there (`get-home`) and the old home is told; if it did not, the old home is told it is cancelled and
`unsettledPromotion` goes. Do not cancel it at the old home while it shows.

If the promoting site could not cancel it (the 409 says so), or was lost before it confirmed, the old home shows the
promotion as `pending` (peer, epoch, since when) with a warning, and refuses to be unfenced. If the promotion did
commit and only its confirmation is late, the new home shows it as unconfirmed (`tell` in `get-home`) and keeps
retrying: once it gets through, the old home records that it was superseded; demote it. If the old home is demoted
before the confirmation gets through (or after it refused one), the new home sees it follow the repository as a
replica, stops retrying, and shows the `tell` as resolved (`confirmed`, with `resolved` saying how), without a
warning; this is audited as `replication.promotion.confirm` with `resolved`.

To give up on a pending promotion:

1. At the **promoting site**, check that the repository is still a replica (`stashyard admin replication
   get-replica libs-release` answers; `get-home` does not). If that site is lost, make sure it did not promote and
   will not come back as a home (keep it down, or demote it first when it is back).
2. At the **old home**, once the promotion is 5 minutes old (`cancellableAt` in its status), cancel it by its epoch
   and unfence:

    ```sh
    stashyard admin replication get-home libs-release           # pending: {peer, epoch, since, cancellableAt}
    stashyard admin replication unfence libs-release -force -cancel-pending 4
    ```

    The cancellation is audited with the unfence (`replication.unfence`, `cancelledPromotion`). A confirmation the
    promoting site sends later is refused; the promoting site then shows that its old home refused it, and warns that
    the old home may be writable.

## Rotate keys

- **Replication key**, at the home: `create-key dr-west`, enter the new key at dr-west (`update-peer hq -key-file`),
  check that dr-west pulls (`get-replica`), then `revoke-key dr-west <id>` the old one. A key used from a new
  address is audited (`replication.key.use`).
- **Link key**, without a gap:

    ```sh
    # at hq: make the next link key (printed once); hq keeps sealing with the current one
    stashyard admin replication link-key dr-west
    # at dr-west: enter it
    stashyard admin replication link-key hq -link-key-file new-link-key
    # at hq, once every replica site holds it
    stashyard admin replication finish-link-key dr-west
    ```

    After a switchover, the site that is now the home runs the first and last steps.

## Decommission a site

1. Make sure no repository has its home at the site (`stashyard admin replication homes` lists none that replicate),
   switching them over first.
2. At the site, delete its replicas, or turn them into ordinary repositories by promoting them with `-force` and
   turning replication off.
3. At every other site, remove the site from `local.replication.peers`, revoke its keys and delete the peer
   (`delete-peer dr-west`): its cursors go with it.
