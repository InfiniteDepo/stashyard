// SPDX-License-Identifier: Apache-2.0
// Replication between sites (docs/replication.md), for administrators, under System → Replication: the peer sites
// (link keys, and the replication keys a peer reads this site's feed with), the repositories replicated here from
// their home at a peer, the repositories whose home is this site (fence, unfence, demote), and divergence (paths
// where a replica and its home differ, until an administrator resolves them). Link keys and replication keys are
// shown once, in a dialog the administrator dismisses. Every action that changes which site writes a repository, or
// what a replica holds, asks for confirmation first.

import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, apiPath, qs } from "../api";
import { Badge, StatusDot, type Tone } from "../chips";
import { Check, Field, Notice, SelectField, TextField, confirmed } from "../components";
import { DataTable, type Column } from "../DataTable";
import { relative } from "../format";
import { useAction, useAsync, type Async } from "../hooks";
import type {
  DemoteResult,
  DivergenceEntry,
  HomeStatus,
  PromoteResult,
  ReplicaStatus,
  ReplicationKey,
  ReplicationPeer,
} from "../types";

interface Status {
  protocol: number;
  pulling: boolean;
  peers: ReplicationPeer[];
  replicas: ReplicaStatus[];
  homes: HomeStatus[];
}

/** A secret shown once: a link key or a replication key. */
interface Once {
  title: string;
  note: ReactNode;
  label: string;
  value: string;
}

const replicaTones: Record<string, Tone> = {
  live: "success",
  backfill: "info",
  paused: "neutral",
  stalled: "warning",
  diverged: "danger",
};

/** A replica's lag, in events and time. */
export function lag(r: Pick<ReplicaStatus, "lagEvents" | "lagSeconds">): string {
  if (r.lagEvents === 0) return "caught up";
  const s = Math.round(r.lagSeconds);
  const t = s < 60 ? `${s}s` : s < 3600 ? `${Math.round(s / 60)}m` : `${Math.round(s / 3600)}h`;
  return `${r.lagEvents} ${r.lagEvents === 1 ? "event" : "events"}, ${t}`;
}

/** A peer's link key state. */
export function linkKeyState(p: ReplicationPeer): string {
  if (p.linkKeyRotating) return "rotating";
  return p.hasLinkKey ? "set" : "none";
}

export function ReplicationPanel() {
  const status = useAsync(() => api.get<Status>("/replication/status"), []);
  const [once, setOnce] = useState<Once>();
  const reload = status.reload;
  return (
    <>
      <p>
        Repositories replicate from their home site to replicas at peer sites. A promotion makes a replica the
        home: fence the old home first, so that it takes no writes the new one would miss.
      </p>
      {status.data && !status.data.pulling && status.data.replicas.length > 0 && (
        <Notice kind="info">
          This node does not run the puller: replicas pull on another node, and their state here may be a few
          seconds old.
        </Notice>
      )}
      <Peers status={status} onSecret={setOnce} onChange={reload} />
      <Replicas status={status} onChange={reload} />
      <Homes status={status} onChange={reload} />
      <Divergence />
      {once && <OnceDialog once={once} onClose={() => setOnce(undefined)} />}
    </>
  );
}

type StatusState = Async<Status>;

function Peers({
  status,
  onSecret,
  onChange,
}: {
  status: StatusState;
  onSecret: (o: Once) => void;
  onChange: () => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [url, setUrl] = useState("");
  const [key, setKey] = useState("");
  const [linkKey, setLinkKey] = useState("");
  const [keysOf, setKeysOf] = useState<string>();
  const [entering, setEntering] = useState<string>();
  const [entered, setEntered] = useState("");

  const showLinkKey = (peer: string, value: string) =>
    onSecret({
      title: "Copy the link key",
      label: "Link key",
      value,
      note: (
        <>
          Enter this link key at <span className="mono">{peer}</span>, the other site, for this site.{" "}
          <strong>You won&apos;t see it again:</strong> if it is lost, rotate the link key.
        </>
      ),
    });

  const create = useAction(async () => {
    const p = await api.post<ReplicationPeer>("/replication/peers", {
      name,
      description,
      url: url || undefined,
      key: key || undefined,
      linkKey: linkKey || undefined,
    });
    setName("");
    setDescription("");
    setUrl("");
    setKey("");
    setLinkKey("");
    onChange();
    if (p.linkKey) showLinkKey(p.name, p.linkKey);
  });
  const rotate = useAction(async (p: ReplicationPeer) => {
    if (
      !confirmed(
        `Make a new link key for ${p.name}? Both keys work until you finish the rotation, once the other site has the new one.`,
      )
    )
      return;
    const res = await api.post<{ linkKey?: string }>(apiPath`/replication/peers/${p.name}/link-key`);
    onChange();
    if (res.linkKey) showLinkKey(p.name, res.linkKey);
  });
  const finish = useAction(async (p: ReplicationPeer) => {
    if (!confirmed(`Finish rotation of ${p.name}? The old link key stops working.`)) return;
    await api.post(apiPath`/replication/peers/${p.name}/link-key/finish`);
    onChange();
  });
  const enter = useAction(async (peer: string) => {
    await api.post(apiPath`/replication/peers/${peer}/link-key`, { linkKey: entered });
    setEntering(undefined);
    setEntered("");
    onChange();
  });
  const remove = useAction(async (p: ReplicationPeer) => {
    if (
      !confirmed(
        `Delete the peer ${p.name}? Its replication keys stop working, and repositories replicated from it stop pulling.`,
      )
    )
      return;
    await api.del(apiPath`/replication/peers/${p.name}`);
    if (keysOf === p.name) setKeysOf(undefined);
    onChange();
  });

  const columns: Column<ReplicationPeer>[] = [
    {
      key: "name",
      header: "Peer",
      sort: (p) => p.name,
      cell: (p) => (
        <>
          <span className="mono">{p.name}</span>
          {p.description && <div className="muted">{p.description}</div>}
        </>
      ),
    },
    {
      key: "url",
      header: "URL",
      mono: true,
      wrap: true,
      cell: (p) => p.url ?? <span className="muted">replicates from here</span>,
    },
    {
      key: "contact",
      header: "Last contact",
      date: true,
      sort: (p) => p.lastContactAt,
      cell: (p) => (p.lastContactAt ? relative(p.lastContactAt) : "never"),
    },
    {
      key: "key",
      header: "Replication key",
      cell: (p) =>
        p.url ? (
          <StatusDot tone={p.hasKey ? "success" : "warning"}>{p.hasKey ? "stored" : "missing"}</StatusDot>
        ) : (
          "—"
        ),
    },
    {
      key: "link",
      header: "Link key",
      sort: (p) => linkKeyState(p),
      cell: (p) => (
        <StatusDot tone={p.linkKeyRotating ? "info" : p.hasLinkKey ? "success" : "warning"}>
          {linkKeyState(p)}
        </StatusDot>
      ),
    },
    {
      key: "actions",
      header: "Actions",
      hideHeader: true,
      cell: (p) => (
        <div className="actions">
          <button
            type="button"
            aria-label={`Keys of ${p.name}`}
            aria-expanded={keysOf === p.name}
            onClick={() => setKeysOf(keysOf === p.name ? undefined : p.name)}
          >
            Keys
          </button>
          <button
            type="button"
            disabled={rotate.busy}
            onClick={() => void rotate.run(p)}
            aria-label={`Rotate link key of ${p.name}`}
          >
            Rotate link key
          </button>
          {p.linkKeyRotating && (
            <button
              type="button"
              disabled={finish.busy}
              onClick={() => void finish.run(p)}
              aria-label={`Finish rotation of ${p.name}`}
            >
              Finish rotation
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              setEntering(p.name);
              setEntered("");
            }}
            aria-label={`Enter link key for ${p.name}`}
          >
            Enter link key
          </button>
          <button
            type="button"
            className="danger"
            disabled={remove.busy}
            onClick={() => void remove.run(p)}
            aria-label={`Delete ${p.name}`}
          >
            Delete
          </button>
        </div>
      ),
    },
  ];

  return (
    <section aria-labelledby="replication-peers">
      <h2 id="replication-peers">Peers</h2>
      <Notice kind="error">
        {create.error || rotate.error || finish.error || enter.error || remove.error}
      </Notice>
      <DataTable
        caption="Peer sites"
        rows={status.data?.peers}
        error={status.error}
        onRetry={status.reload}
        rowKey={(p) => p.name}
        noun={["peer", "peers"]}
        empty="No peer sites."
        initialSort={{ key: "name" }}
        columns={columns}
      />
      {entering && (
        <form
          aria-label={`Link key for ${entering}`}
          onSubmit={(e) => {
            e.preventDefault();
            void enter.run(entering);
          }}
        >
          <h3>Enter link key for {entering}</h3>
          <TextField
            label="Link key"
            hint="As the other site showed it. If this peer has a link key already, it becomes the next one (a rotation)."
            className="mono"
            autoComplete="off"
            required
            value={entered}
            onChange={(e) => setEntered(e.target.value)}
          />
          <div className="actions">
            <button type="submit" className="primary" disabled={enter.busy || !entered}>
              Save link key
            </button>
            <button type="button" onClick={() => setEntering(undefined)}>
              Cancel
            </button>
          </div>
        </form>
      )}
      {keysOf && <PeerKeys key={keysOf} peer={keysOf} onSecret={onSecret} />}
      <h3>Add a peer</h3>
      <form
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          void create.run();
        }}
      >
        <div className="grid">
          <TextField
            label="Name"
            hint="Lowercase letters, digits and dashes, e.g. dr-site."
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <TextField
            label="Description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
          <TextField
            label="URL"
            hint="Only for a peer that is the home of repositories replicated here, e.g. https://registry.example.org."
            type="url"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          <TextField
            label="Replication key"
            hint="The key (syr_…) the home made for this site; needs the URL."
            autoComplete="off"
            className="mono"
            value={key}
            onChange={(e) => setKey(e.target.value)}
          />
          <TextField
            label="Link key from the other site"
            hint="Leave empty to make one here: it is shown once, to enter at the other site."
            autoComplete="off"
            className="mono"
            value={linkKey}
            onChange={(e) => setLinkKey(e.target.value)}
          />
        </div>
        <div className="actions">
          <button type="submit" className="primary" disabled={create.busy || !name}>
            Add peer
          </button>
        </div>
      </form>
    </section>
  );
}

/** The replication keys a peer reads this site's feed with. */
function PeerKeys({ peer, onSecret }: { peer: string; onSecret: (o: Once) => void }) {
  const keys = useAsync(
    () => api.get<{ keys: ReplicationKey[] }>(apiPath`/replication/peers/${peer}/keys`).then((r) => r.keys),
    [peer],
  );
  const [name, setName] = useState("");
  const [expiresIn, setExpiresIn] = useState("");
  const create = useAction(async () => {
    const k = await api.post<ReplicationKey & { secret: string }>(apiPath`/replication/peers/${peer}/keys`, {
      name,
      expiresIn: expiresIn || undefined,
    });
    setName("");
    setExpiresIn("");
    keys.reload();
    onSecret({
      title: "Copy the replication key",
      label: "Replication key",
      value: k.secret,
      note: (
        <>
          Enter this key at <span className="mono">{peer}</span> as the key of this site.{" "}
          <strong>You won&apos;t see it again:</strong> if it is lost, create another and revoke this one.
        </>
      ),
    });
  });
  const revoke = useAction(async (k: ReplicationKey) => {
    if (!confirmed(`Revoke the replication key ${k.name} of ${peer}? ${peer} can no longer read with it.`))
      return;
    await api.del(apiPath`/replication/peers/${peer}/keys/${k.id}`);
    keys.reload();
  });
  const columns: Column<ReplicationKey>[] = [
    { key: "name", header: "Name", sort: (k) => k.name, cell: (k) => k.name },
    { key: "hint", header: "Key", mono: true, cell: (k) => k.hint },
    {
      key: "used",
      header: "Last used",
      date: true,
      sort: (k) => k.lastUsedAt,
      cell: (k) =>
        k.lastUsedAt ? `${relative(k.lastUsedAt)}${k.lastUsedIp ? ` from ${k.lastUsedIp}` : ""}` : "never",
    },
    {
      key: "expires",
      header: "Expires",
      date: true,
      sort: (k) => k.expiresAt,
      cell: (k) => (k.expiresAt ? relative(k.expiresAt) : "never"),
    },
    {
      key: "actions",
      header: "Actions",
      hideHeader: true,
      cell: (k) => (
        <button
          type="button"
          className="danger"
          disabled={revoke.busy}
          onClick={() => void revoke.run(k)}
          aria-label={`Revoke ${k.name}`}
        >
          Revoke
        </button>
      ),
    },
  ];
  return (
    <section aria-labelledby="replication-keys">
      <h3 id="replication-keys">Replication keys of {peer}</h3>
      <Notice kind="error">{create.error || revoke.error}</Notice>
      <DataTable
        caption={`Replication keys of ${peer}`}
        rows={keys.data}
        error={keys.error}
        onRetry={keys.reload}
        rowKey={(k) => k.id}
        noun={["key", "keys"]}
        empty={`No replication keys: ${peer} cannot read this site's feed.`}
        initialSort={{ key: "name" }}
        columns={columns}
      />
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void create.run();
        }}
      >
        <div className="grid">
          <TextField label="Key name" value={name} onChange={(e) => setName(e.target.value)} />
          <TextField
            label="Expires in"
            hint="e.g. 90d; empty: never."
            value={expiresIn}
            onChange={(e) => setExpiresIn(e.target.value)}
          />
        </div>
        <div className="actions">
          <button type="submit" disabled={create.busy}>
            Create key
          </button>
        </div>
      </form>
    </section>
  );
}

function Replicas({ status, onChange }: { status: StatusState; onChange: () => void }) {
  const [promoting, setPromoting] = useState<string>();
  const [result, setResult] = useState<string[]>();
  const act = useAction(async (r: ReplicaStatus, action: "resync" | "retry" | "pause" | "resume") => {
    if (
      action === "resync" &&
      !confirmed(
        `Resync ${r.repository} from a snapshot of its home? It compares every path again; paths kept locally stay as they are.`,
      )
    )
      return;
    await api.post(apiPath`/replication/replicas/${r.repository}/${action}`);
    onChange();
  });
  const columns: Column<ReplicaStatus>[] = [
    {
      key: "repository",
      header: "Repository",
      sort: (r) => r.repository,
      cell: (r) => (
        <>
          <span className="mono">{r.repository}</span>{" "}
          {r.keptPaths > 0 && (
            <Badge tone="warning" title="Paths where an administrator kept this site's version">
              kept locally, differs from home: {r.keptPaths}
            </Badge>
          )}
          {r.openDivergence > 0 && <Badge tone="danger">{r.openDivergence} open divergence</Badge>}
          {r.lastError && <div className="field-error">{r.lastError}</div>}
          {r.homeWarning && <div className="muted">{r.homeWarning}</div>}
          {r.siteWarning && <div className="muted">{r.siteWarning}</div>}
        </>
      ),
    },
    {
      key: "home",
      header: "Home",
      mono: true,
      sort: (r) => r.peer,
      cell: (r) => `${r.peer}/${r.homeRepository}`,
    },
    {
      key: "state",
      header: "State",
      sort: (r) => r.state,
      cell: (r) => (
        <Badge tone={replicaTones[r.state] ?? "neutral"} dot>
          {r.state}
        </Badge>
      ),
    },
    { key: "lag", header: "Lag", sort: (r) => r.lagEvents, num: true, cell: (r) => lag(r) },
    {
      key: "cursor",
      header: "Cursor / head",
      num: true,
      optional: true,
      cell: (r) => `${r.cursor} / ${r.head ?? "?"}`,
    },
    {
      key: "epoch",
      header: "Home epoch",
      num: true,
      optional: true,
      cell: (r) => r.homeEpoch ?? "—",
    },
    {
      key: "fence",
      header: "Promotion",
      cell: (r) =>
        r.promotable ? (
          <StatusDot tone="success">home fenced, promotable</StatusDot>
        ) : r.homeFencedSeq !== undefined ? (
          <StatusDot tone="warning">home fenced, catching up</StatusDot>
        ) : (
          <StatusDot tone="neutral">home not fenced</StatusDot>
        ),
    },
    {
      key: "actions",
      header: "Actions",
      hideHeader: true,
      cell: (r) => (
        <div className="actions">
          <button
            type="button"
            disabled={act.busy}
            onClick={() => void act.run(r, "resync")}
            aria-label={`Resync ${r.repository}`}
          >
            Resync
          </button>
          {(r.state === "stalled" || r.state === "diverged") && (
            <button
              type="button"
              disabled={act.busy}
              onClick={() => void act.run(r, "retry")}
              aria-label={`Retry ${r.repository}`}
            >
              Retry
            </button>
          )}
          <button
            type="button"
            disabled={act.busy}
            onClick={() => void act.run(r, r.state === "paused" ? "resume" : "pause")}
            aria-label={`${r.state === "paused" ? "Resume" : "Pause"} ${r.repository}`}
          >
            {r.state === "paused" ? "Resume" : "Pause"}
          </button>
          <button
            type="button"
            className="danger"
            onClick={() => {
              setResult(undefined);
              setPromoting(r.repository);
            }}
            aria-label={`Promote ${r.repository}`}
          >
            Promote
          </button>
        </div>
      ),
    },
  ];
  const replica = status.data?.replicas.find((r) => r.repository === promoting);
  return (
    <section aria-labelledby="replication-replicas">
      <h2 id="replication-replicas">Replicas</h2>
      <Notice kind="error">{act.error}</Notice>
      {result && (
        <Notice kind="success">
          <ul>
            {result.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </Notice>
      )}
      <DataTable
        caption="Repositories replicated here"
        rows={status.data?.replicas}
        error={status.error}
        onRetry={status.reload}
        rowKey={(r) => r.repository}
        noun={["replica", "replicas"]}
        empty="No repository replicates here from a peer."
        initialSort={{ key: "repository" }}
        columns={columns}
      />
      {replica && (
        <PromoteForm
          key={replica.repository}
          replica={replica}
          onCancel={() => setPromoting(undefined)}
          onDone={(res) => {
            setPromoting(undefined);
            setResult([`Promoted ${res.repository} at epoch ${res.epoch}.`, ...res.warnings]);
            onChange();
          }}
        />
      )}
    </section>
  );
}

function PromoteForm({
  replica,
  onCancel,
  onDone,
}: {
  replica: ReplicaStatus;
  onCancel: () => void;
  onDone: (r: PromoteResult) => void;
}) {
  const [force, setForce] = useState(false);
  const promote = useAction(async () => {
    const msg = force
      ? `Force the promotion of ${replica.repository}? Writes its home made that were not applied here are lost to this site, and the old home must be demoted before it takes writes again.`
      : `Promote ${replica.repository}? It becomes the home and takes writes; ${replica.peer} must stay fenced and be demoted.`;
    if (!confirmed(msg)) return;
    onDone(
      await api.post<PromoteResult>(apiPath`/replication/replicas/${replica.repository}/promote`, { force }),
    );
  });
  return (
    <form
      aria-label={`Promote ${replica.repository}`}
      onSubmit={(e) => {
        e.preventDefault();
        void promote.run();
      }}
    >
      <h3>Promote {replica.repository}</h3>
      <p>
        Promoting makes this site the home of <span className="mono">{replica.repository}</span>. Fence it at{" "}
        <span className="mono">{replica.peer}</span> first, and wait until every change is applied here.
      </p>
      {!replica.promotable && (
        <Notice kind="info">
          {replica.homeWarning || "The home is not fenced, or not every change of it is applied here yet."}
        </Notice>
      )}
      <Notice kind="error">{promote.error}</Notice>
      <Check
        label="Force: promote without checking the home (for a home that is lost)"
        checked={force}
        onChange={(e) => setForce(e.target.checked)}
      />
      {force && (
        <Notice kind="error">
          <strong>A forced promotion can lose writes.</strong> Changes the home made that were not applied
          here are not on this site. If the old home comes back, it is refused by its replicas until it is
          demoted, and its unreplicated writes are listed as divergence.
        </Notice>
      )}
      <div className="actions">
        <button type="submit" className="danger" disabled={promote.busy}>
          {force ? "Force promotion" : "Promote"}
        </button>
        <button type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function Homes({ status, onChange }: { status: StatusState; onChange: () => void }) {
  const [demoting, setDemoting] = useState<string>();
  const [result, setResult] = useState<string[]>();
  const fence = useAction(async (h: HomeStatus) => {
    // Only the peer the repository is fenced for may tell it of its promotion: with several, ask which.
    let peer: string | undefined;
    if (h.peers.length > 1) {
      peer = window
        .prompt(`Fence ${h.repository} for the promotion of which peer? (${h.peers.join(", ")})`)
        ?.trim();
      if (!peer) return;
    }
    if (
      !confirmed(
        `Fence ${h.repository}? It becomes read-only here, so that ${peer ? `the replica at ${peer}` : "a replica"} can be promoted in its place.`,
      )
    )
      return;
    await api.post(apiPath`/replication/homes/${h.repository}/fence`, peer ? { peer } : undefined);
    onChange();
  });
  const unfence = useAction(async (h: HomeStatus) => {
    const p = h.pending;
    if (
      !confirmed(
        p
          ? `Cancel the promotion peer ${p.peer} told this site of (epoch ${p.epoch}), and unfence ${h.repository}? Only do this once you have checked at ${p.peer} that its repository is still a replica: if it was promoted, two homes taking writes diverge.`
          : `Unfence ${h.repository}? Only do this if no replica was promoted in its place: two homes taking writes diverge.`,
      )
    )
      return;
    await api.post(
      apiPath`/replication/homes/${h.repository}/unfence`,
      p ? { force: true, cancelPending: p.epoch } : { force: true },
    );
    onChange();
  });
  const columns: Column<HomeStatus>[] = [
    {
      key: "repository",
      header: "Repository",
      sort: (h) => h.repository,
      cell: (h) => (
        <>
          <span className="mono">{h.repository}</span>
          {h.warning && <div className="muted">{h.warning}</div>}
        </>
      ),
    },
    {
      key: "peers",
      header: "Peers",
      mono: true,
      cell: (h) => (h.enabled ? h.peers.join(", ") || "—" : "replication off"),
    },
    { key: "epoch", header: "Epoch", num: true, sort: (h) => h.epoch, cell: (h) => h.epoch },
    {
      key: "fenced",
      header: "Fenced",
      sort: (h) => h.fencedAt,
      cell: (h) =>
        h.supersededEpoch !== undefined ? (
          <StatusDot tone="danger">superseded (epoch {h.supersededEpoch})</StatusDot>
        ) : h.pending ? (
          <StatusDot tone="danger">
            promotion pending ({h.pending.peer}, epoch {h.pending.epoch})
          </StatusDot>
        ) : h.fencedAt ? (
          <StatusDot tone="warning">
            fenced {relative(h.fencedAt)}
            {h.fencedFor && ` for ${h.fencedFor}`}
          </StatusDot>
        ) : (
          <StatusDot tone="success">takes writes</StatusDot>
        ),
    },
    {
      key: "actions",
      header: "Actions",
      hideHeader: true,
      cell: (h) => (
        <div className="actions">
          {h.fencedAt ? (
            h.supersededEpoch === undefined && (
              <button
                type="button"
                disabled={unfence.busy}
                onClick={() => void unfence.run(h)}
                aria-label={`Unfence ${h.repository}`}
              >
                Unfence
              </button>
            )
          ) : (
            <button
              type="button"
              className="danger"
              disabled={fence.busy}
              onClick={() => void fence.run(h)}
              aria-label={`Fence ${h.repository}`}
            >
              Fence
            </button>
          )}
          <button
            type="button"
            className="danger"
            onClick={() => {
              setResult(undefined);
              setDemoting(h.repository);
            }}
            aria-label={`Demote ${h.repository}`}
          >
            Demote
          </button>
        </div>
      ),
    },
  ];
  const peers = (status.data?.peers ?? []).filter((p) => p.url).map((p) => p.name);
  return (
    <section aria-labelledby="replication-homes">
      <h2 id="replication-homes">Homes</h2>
      <Notice kind="error">{fence.error || unfence.error}</Notice>
      {result && (
        <Notice kind="success">
          <ul>
            {result.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </Notice>
      )}
      <DataTable
        caption="Repositories whose home is this site"
        rows={status.data?.homes}
        error={status.error}
        onRetry={status.reload}
        rowKey={(h) => h.repository}
        noun={["repository", "repositories"]}
        empty="No repository whose home is this site replicates."
        initialSort={{ key: "repository" }}
        columns={columns}
      />
      {demoting && (
        <DemoteForm
          key={demoting}
          repository={demoting}
          peers={peers}
          onCancel={() => setDemoting(undefined)}
          onDone={(res) => {
            setDemoting(undefined);
            setResult([
              `${res.repository} is now a replica of ${res.newHome}; ${res.unreplicated} unreplicated ${
                res.unreplicated === 1 ? "write is" : "writes are"
              } listed as divergence.`,
              ...res.warnings,
            ]);
            onChange();
          }}
        />
      )}
    </section>
  );
}

function DemoteForm({
  repository,
  peers,
  onCancel,
  onDone,
}: {
  repository: string;
  peers: string[];
  onCancel: () => void;
  onDone: (r: DemoteResult) => void;
}) {
  const [peer, setPeer] = useState(peers[0] ?? "");
  const [home, setHome] = useState("");
  const [force, setForce] = useState(false);
  const demote = useAction(async () => {
    if (
      !confirmed(
        `Demote ${repository} to a replica of ${peer}? It follows ${peer} from now on; writes ${peer} never received are listed as divergence.`,
      )
    )
      return;
    onDone(
      await api.post<DemoteResult>(apiPath`/replication/homes/${repository}/demote`, {
        peer,
        repository: home || undefined,
        force,
      }),
    );
  });
  return (
    <form
      aria-label={`Demote ${repository}`}
      onSubmit={(e) => {
        e.preventDefault();
        void demote.run();
      }}
    >
      <h3>Demote {repository}</h3>
      <p>Make this repository a replica of the site promoted in its place.</p>
      <Notice kind="error">{demote.error}</Notice>
      {peers.length === 0 ? (
        <Notice kind="info">Add the new home as a peer with its URL and replication key first.</Notice>
      ) : (
        <>
          <div className="grid">
            <SelectField
              label="New home"
              value={peer}
              onChange={(e) => setPeer(e.target.value)}
              options={peers}
            />
            <TextField
              label="Repository at the new home"
              hint={`Default: ${repository}.`}
              value={home}
              onChange={(e) => setHome(e.target.value)}
            />
          </div>
          <Check
            label="Force: demote even if the new home's cursor cannot tell which writes it lacks"
            checked={force}
            onChange={(e) => setForce(e.target.checked)}
          />
        </>
      )}
      <div className="actions">
        <button type="submit" className="danger" disabled={demote.busy || !peer}>
          Demote
        </button>
        <button type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

const statuses: [string, string][] = [
  ["open", "Open"],
  ["kept", "Kept locally"],
  ["resolved", "Resolved"],
  ["all", "All"],
];

function entryStatus(e: DivergenceEntry): string {
  if (!e.resolvedAt) return "open";
  return e.kept ? "kept locally" : `resolved: ${e.resolution || "closed"}`;
}

function Divergence() {
  const [repository, setRepository] = useState("");
  const [status, setStatus] = useState("open");
  const [filter, setFilter] = useState({ repository: "", status: "open" });
  const [inspect, setInspect] = useState<number>();
  const entries = useAsync(
    () =>
      api
        .get<{ entries: DivergenceEntry[] }>(
          "/replication/divergence" +
            qs({ repository: filter.repository || undefined, status: filter.status }),
        )
        .then((r) => r.entries),
    [filter],
  );
  const columns: Column<DivergenceEntry>[] = [
    { key: "id", header: "ID", num: true, sort: (e) => e.id, cell: (e) => e.id },
    {
      key: "repository",
      header: "Repository",
      mono: true,
      sort: (e) => e.repository,
      cell: (e) => e.repository,
    },
    { key: "path", header: "Path", mono: true, wrap: true, sort: (e) => e.path, cell: (e) => e.path },
    { key: "reason", header: "Reason", sort: (e) => e.reason, cell: (e) => e.reason },
    { key: "status", header: "Status", cell: (e) => entryStatus(e) },
    {
      key: "detected",
      header: "Detected",
      date: true,
      optional: true,
      sort: (e) => e.detectedAt,
      cell: (e) => relative(e.detectedAt),
    },
    {
      key: "actions",
      header: "Actions",
      hideHeader: true,
      cell: (e) => (
        <button type="button" onClick={() => setInspect(e.id)} aria-label={`Inspect entry ${e.id}`}>
          Inspect
        </button>
      ),
    },
  ];
  return (
    <section aria-labelledby="replication-divergence">
      <h2 id="replication-divergence">Divergence</h2>
      <form
        aria-label="Divergence filter"
        onSubmit={(e) => {
          e.preventDefault();
          setFilter({ repository: repository.trim(), status });
        }}
      >
        <div className="grid">
          <TextField
            label="Repository"
            hint="Empty: every repository."
            value={repository}
            onChange={(e) => setRepository(e.target.value)}
          />
          <SelectField
            label="Status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            options={statuses}
          />
        </div>
        <div className="actions">
          <button type="submit">Filter</button>
        </div>
      </form>
      <DataTable
        caption="Divergence entries"
        rows={entries.data}
        error={entries.error}
        onRetry={entries.reload}
        rowKey={(e) => e.id}
        noun={["entry", "entries"]}
        empty="No divergence: replicas hold what their homes hold."
        initialSort={{ key: "id" }}
        columns={columns}
      />
      {inspect !== undefined && (
        <DivergenceDetail
          key={inspect}
          id={inspect}
          onClose={() => setInspect(undefined)}
          onResolved={entries.reload}
        />
      )}
    </section>
  );
}

function DivergenceDetail({
  id,
  onClose,
  onResolved,
}: {
  id: number;
  onClose: () => void;
  onResolved: () => void;
}) {
  const entry = useAsync(() => api.get<DivergenceEntry>(apiPath`/replication/divergence/${id}`), [id]);
  const resolve = useAction(async (resolution: "home" | "replica" | "discard") => {
    const reason = entry.data?.reason;
    const what = {
      home:
        reason === "local_hold"
          ? "release the legal hold placed at this site on the path (audited as a release), and take the home's version"
          : "take the home's version (the replica converges the path to its home; refused while a legal hold placed at this site holds it)",
      replica: "keep this site's version (it stays until the path changes at the home)",
      discard:
        reason === "unreplicated"
          ? "close the entry: the path is no longer parked, and this site's version is replaced by the home's at its next change there or the next reconcile"
          : "close the entry; nothing changes now, and the path follows its home from its next change there or the next reconcile",
    }[resolution];
    if (!confirmed(`Resolve divergence entry ${id}: ${what}?`)) return;
    await api.post(apiPath`/replication/divergence/${id}/resolve`, { resolution });
    entry.reload();
    onResolved();
  });
  const e = entry.data;
  return (
    <section aria-labelledby={`divergence-${id}`}>
      <h3 id={`divergence-${id}`}>Divergence entry {id}</h3>
      <Notice kind="error">{entry.error?.message || resolve.error}</Notice>
      {e && (
        <>
          <dl className="props">
            <dt>Repository</dt>
            <dd className="mono">{e.repository}</dd>
            <dt>Path</dt>
            <dd className="mono">{e.path}</dd>
            <dt>Reason</dt>
            <dd>{e.reason}</dd>
            <dt>Home digest</dt>
            <dd className="mono">{e.homeDigest || "—"}</dd>
            <dt>Digest when detected</dt>
            <dd className="mono">{e.localDigest || "—"}</dd>
            <dt>Current digest here</dt>
            <dd className="mono">{e.currentDigest ?? "nothing at this path"}</dd>
            <dt>Status</dt>
            <dd>
              {entryStatus(e)}
              {e.resolvedBy && ` by ${e.resolvedBy} ${relative(e.resolvedAt)}`}
            </dd>
          </dl>
          {!e.resolvedAt && (
            <div className="actions">
              <button type="button" disabled={resolve.busy} onClick={() => void resolve.run("home")}>
                Take home&apos;s version
              </button>
              <button type="button" disabled={resolve.busy} onClick={() => void resolve.run("replica")}>
                Keep this site&apos;s version
              </button>
              <button type="button" disabled={resolve.busy} onClick={() => void resolve.run("discard")}>
                Discard
              </button>
            </div>
          )}
        </>
      )}
      <div className="actions">
        <button type="button" onClick={onClose}>
          Close
        </button>
      </div>
    </section>
  );
}

/** Shows a secret once, in a modal dialog the administrator dismisses; closing it drops the secret. */
function OnceDialog({ once, onClose }: { once: Once; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const [copied, setCopied] = useState(false);
  const id = useId();
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal?.();
    input.current?.focus();
    input.current?.select();
  }, []);
  const close = () => {
    const d = ref.current;
    if (d?.open && d.close)
      d.close(); // fires the close event, which calls onClose
    else onClose();
  };
  return (
    <dialog
      ref={ref}
      className="modal"
      aria-labelledby={id + "-title"}
      aria-describedby={id + "-note"}
      onClose={onClose}
    >
      <h2 id={id + "-title"}>{once.title}</h2>
      <p id={id + "-note"}>{once.note}</p>
      <Field label={once.label}>
        {(p) => <input {...p} ref={input} className="mono" readOnly value={once.value} />}
      </Field>
      <div className="actions">
        <button
          type="button"
          onClick={() =>
            void navigator.clipboard?.writeText(once.value).then(
              () => setCopied(true),
              () => setCopied(false),
            )
          }
        >
          Copy
        </button>
        <button type="button" className="primary" onClick={close}>
          Done
        </button>
      </div>
      <p className="visually-hidden" role="status">
        {copied ? "Copied." : ""}
      </p>
    </dialog>
  );
}
