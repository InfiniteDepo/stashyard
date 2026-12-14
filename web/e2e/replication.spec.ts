// SPDX-License-Identifier: Apache-2.0
// Replication in the portal (System → Replication), on one site: an administrator adds a peer site, whose link key
// is shown once in a dialog, creates and revokes a replication key for it, then fences and unfences a repository
// whose home is this site and that replicates to the peer, each after a confirmation. The site has no replicas, so
// there is no divergence to list.

import { expect, test } from "@playwright/test";
import { api, expectAccessible, run, signIn } from "./helpers";

const peer = `e2e-peer-${run}`;
const repo = `e2e-repl-${run}`;

test("an administrator links a peer, manages its keys, and fences a home repository", async ({
  page,
  request,
}) => {
  await signIn(page);
  await page.goto("/ui/system/replication");
  await expect(page.getByRole("heading", { name: "Peers" })).toBeVisible();

  // A peer without a URL replicates from this site: Stashyard makes its link key and shows it once.
  await page.getByLabel(/^Name/).fill(peer);
  await page.getByLabel(/^Description/).fill("end-to-end peer");
  await page.getByRole("button", { name: "Add peer" }).click();
  const linkDialog = page.getByRole("dialog", { name: "Copy the link key" });
  await expect(linkDialog).toBeVisible();
  const linkKey = await linkDialog.getByLabel("Link key").inputValue();
  expect(Buffer.from(linkKey, "base64")).toHaveLength(32);
  await expectAccessible(page);
  await linkDialog.getByRole("button", { name: "Done" }).click();
  await expect(linkDialog).toHaveCount(0);
  await expect(page.getByText(linkKey)).toHaveCount(0);
  const peers = page.getByRole("table", { name: "Peer sites" });
  const row = peers.getByRole("row").filter({ hasText: peer });
  await expect(row).toContainText("replicates from here");
  await expect(row).toContainText("set");

  // A replication key: its secret is shown once, and revoking it asks first.
  page.on("dialog", (d) => void d.accept());
  await page.getByRole("button", { name: `Keys of ${peer}` }).click();
  await page.getByLabel("Key name").fill("primary");
  await page.getByRole("button", { name: "Create key" }).click();
  const keyDialog = page.getByRole("dialog", { name: "Copy the replication key" });
  await expect(keyDialog.getByLabel("Replication key")).toHaveValue(/^syr_/);
  await keyDialog.getByRole("button", { name: "Done" }).click();
  await expect(keyDialog).toHaveCount(0);
  const keys = page.getByRole("table", { name: `Replication keys of ${peer}` });
  await expect(keys.getByRole("row").filter({ hasText: "primary" })).toBeVisible();
  await page.getByRole("button", { name: "Revoke primary" }).click();
  await expect(page.getByText(`No replication keys: ${peer} cannot read this site's feed.`)).toBeVisible();

  // A repository whose home is this site, replicating to the peer: fenced and unfenced, after confirmation.
  await api(request, "POST", "/api/v1/repositories", {
    name: repo,
    format: "generic",
    kind: "local",
    local: { replication: { enabled: true, peers: [peer] } },
  });
  await page.reload();
  const homes = page.getByRole("table", { name: "Repositories whose home is this site" });
  const home = homes.getByRole("row").filter({ hasText: repo });
  await expect(home).toContainText("takes writes");
  await expect(home).toContainText(peer);
  await page.getByRole("button", { name: `Fence ${repo}` }).click();
  await expect(home).toContainText("fenced");
  await expect(page.getByRole("button", { name: `Unfence ${repo}` })).toBeVisible();
  const fenced = (await (await api(request, "GET", `/api/v1/replication/homes/${repo}`)).json()) as {
    fencedAt?: string;
    epoch: number;
  };
  expect(fenced.fencedAt).toBeTruthy();
  await page.getByRole("button", { name: `Unfence ${repo}` }).click();
  await expect(home).toContainText("takes writes");

  // Nothing replicates here, so there is no divergence for the repository.
  await page.getByLabel("Repository", { exact: true }).fill(repo);
  await page.getByLabel("Status").selectOption("all");
  await page.getByRole("button", { name: "Filter" }).click();
  await expect(page.getByText("No divergence: replicas hold what their homes hold.")).toBeVisible();

  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await expectAccessible(page);
  }
});
