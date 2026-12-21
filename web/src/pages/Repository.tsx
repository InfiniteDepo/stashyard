// SPDX-License-Identifier: Apache-2.0

import { apiPath, api } from "../api";
import { useSession } from "../auth";
import { FormatChip, KindChip } from "../chips";
import { Await, Loading, Notice, Page, Tabs, confirmed } from "../components";
import { useAction, useAsync, useTitle, type Async } from "../hooks";
import { navigate } from "../router";
import type { Repository } from "../types";
import { Browse, useTree, type TreeList } from "./Browse";
import { CleanupTab } from "./Cleanup";
import { ExportsTab } from "./Exports";
import { RepositoryForm } from "./RepositoryForm";
import { RepoSecurity } from "./RepoSecurity";
import { SetMeUp } from "./SetMeUp";
import { TrashTab } from "./Trash";
import { Upload } from "./Upload";
import { WebhooksPanel } from "./Webhooks";

export function RepositoryPage({ name, tab }: { name: string; tab: string }) {
  const state = useAsync(() => api.get<Repository>(apiPath`/repositories/${name}`), [name]);
  const tree = useTree(name, tab === "browse");
  useTitle(name);
  return (
    <Await state={state}>
      {(rp) => <RepositoryView rp={rp} tab={tab} reload={state.reload} tree={tree} />}
    </Await>
  );
}

function RepositoryView({
  rp,
  tab,
  reload,
  tree,
}: {
  rp: Repository;
  tab: string;
  reload: () => void;
  tree: Async<TreeList | undefined>;
}) {
  const { me } = useSession();
  // Webhooks, cleanup and the trash are for those who may manage all of the repository: admins, and whoever the
  // webhook list answers for (it needs the same permission; no endpoint tells a non-admin what they may do). The
  // answer names its repository, so B never shows A's while it loads.
  const probe = useAsync(
    () =>
      (me.admin
        ? Promise.resolve(true)
        : api.get(apiPath`/repositories/${rp.name}/webhooks`).then(
            () => true,
            () => false,
          )
      ).then((ok) => ({ name: rp.name, ok })),
    [rp.name, me.admin],
  );
  const manages = probe.data?.name === rp.name && probe.data.ok;
  const probing = probe.data?.name !== rp.name;
  const remove = useAction(async () => {
    await api.del(apiPath`/repositories/${rp.name}`);
    navigate("/repositories");
  });
  const base = `/repositories/${rp.name}`;
  const tabs: [string, string, string][] = [
    ["browse", "Browse", base],
    ["setup", "Set me up", `${base}/setup`],
  ];
  const uploads = rp.kind === "local" || (rp.kind === "virtual" && !!rp.virtual?.defaultDeploy);
  if (uploads) tabs.push(["upload", "Upload", `${base}/upload`]);
  tabs.push(["security", "Security", `${base}/security`]);
  if (rp.kind !== "virtual" && manages) {
    tabs.push(["cleanup", "Cleanup", `${base}/cleanup`]);
    tabs.push(["trash", "Trash", `${base}/trash`]);
  }
  const exports = rp.kind === "local" && (rp.local?.exportTargets?.length ?? 0) > 0;
  if (exports) tabs.push(["exports", "Exports", `${base}/exports`]);
  if (manages) tabs.push(["webhooks", "Webhooks", `${base}/webhooks`]);
  if (me.admin) tabs.push(["settings", "Settings", `${base}/settings`]);

  let body;
  switch (tab) {
    case "browse":
      body = <Browse rp={rp} tree={tree} />;
      break;
    case "setup":
      body = <SetMeUp rp={rp} />;
      break;
    case "upload":
      body = uploads ? <Upload rp={rp} /> : null;
      break;
    case "security":
      body = <RepoSecurity rp={rp} />;
      break;
    case "cleanup":
      body = manages ? <CleanupTab rp={rp} onSaved={reload} /> : probing ? <Loading /> : null;
      break;
    case "trash":
      body = manages ? <TrashTab rp={rp} /> : probing ? <Loading /> : null;
      break;
    case "exports":
      body = exports ? <ExportsTab rp={rp} /> : null;
      break;
    case "webhooks":
      body = manages ? <WebhooksPanel repository={rp.name} /> : probing ? <Loading /> : null;
      break;
    case "settings":
      body = me.admin ? (
        <>
          <RepositoryForm existing={rp} onSaved={reload} />
          <h2>Delete repository</h2>
          <p>Deletes the repository and every artifact in it. This cannot be undone.</p>
          <Notice kind="error">{remove.error}</Notice>
          <button
            type="button"
            className="danger"
            disabled={remove.busy}
            onClick={() =>
              confirmed(`Delete repository ${rp.name} and all its artifacts?`) && void remove.run()
            }
          >
            Delete {rp.name}
          </button>
        </>
      ) : null;
      break;
  }
  return (
    <Page
      title={
        <>
          {rp.name} <FormatChip format={rp.format} /> <KindChip kind={rp.kind} />
        </>
      }
    >
      {rp.description && <p>{rp.description}</p>}
      <Tabs label="Repository sections" tabs={tabs} current={tab} />
      {body ?? <p>There is no such section.</p>}
    </Page>
  );
}
