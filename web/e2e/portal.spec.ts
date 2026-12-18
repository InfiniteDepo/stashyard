// SPDX-License-Identifier: Apache-2.0
// The portal end to end on the compose stack: sign-in (local, OIDC, SAML), repositories, users, groups and
// permissions, upload and browse, cleanup rules with preview, run, trash and restore, export targets, a blocked artifact, an
// exception request and its approval, the blocked-downloads chart, SBOM links, format-aware uploads, accessibility in both themes, and the
// phone layout.

import { expect, test, type Page } from "@playwright/test";
import { adminPassword, adminUser, api, asAdmin, expectAccessible, run, signIn, tgz, zip } from "./helpers";

const repo = `e2e-libs-${run}`;
const group = `e2e-devs-${run}`;
const dev = `e2e-dev-${run}`;
const devPassword = "e2e-dev-password-1";
const pkg = `e2e-vulnerable-${run}`;
const advisory = `GHSA-e2e0-${run.slice(-4).padStart(4, "0")}-0001`;

test.describe.configure({ mode: "serial" });

async function openRepo(page: Page, tab?: string) {
  await page.goto(`/ui/repositories/${repo}${tab ? "/" + tab : ""}`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(repo);
}

async function upload(page: Page, folder: string, names: string[]) {
  await openRepo(page, "upload");
  await page.getByLabel("Folder").fill(folder);
  await page.getByLabel("Files").setInputFiles(
    names.map((name) => ({
      name,
      mimeType: "application/gzip",
      buffer: Buffer.from(`content of ${folder}/${name}`),
    })),
  );
  await page.getByRole("button", { name: "Upload", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "uploaded" })).toHaveText(
    `${names.length} of ${names.length} uploaded.`,
  );
}

test("local sign-in rejects a wrong password, then signs in", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/ui\/$/);
  await page.getByLabel("Username", { exact: true }).fill("admin");
  await page.getByLabel("Password").fill("not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expectAccessible(page);
  await signIn(page);
  await expect(page.getByRole("heading", { name: /Welcome/ })).toBeVisible();
});

test("/ui/login signs in, then goes on to a safe next, never to another site", async ({ page }) => {
  await page.goto("/ui/login?next=" + encodeURIComponent("/repositories?kind=local"));
  await page.getByLabel("Username", { exact: true }).fill(adminUser);
  await page.getByLabel("Password").fill(adminPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/ui\/repositories\?kind=local$/);
  await expect(page.getByRole("heading", { level: 1, name: "Repositories" })).toBeVisible();

  // Already signed in: /ui/login goes straight on, and a next naming another site goes home instead.
  await page.goto("/ui/login?next=" + encodeURIComponent("//evil.example/ui/"));
  await expect(page).toHaveURL(/\/ui\/$/);
  await expect(page.getByRole("heading", { name: /Welcome/ })).toBeVisible();
  expect(new URL(page.url()).host).not.toBe("evil.example");
  await page.goto("/ui/login");
  await expect(page).toHaveURL(/\/ui\/$/);
  await expect(page.getByRole("heading", { name: "Not found" })).toHaveCount(0);
});

test("admin creates a repository, a user, a group and a permission target", async ({ page }) => {
  await signIn(page);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Repositories" }).click();
  await page.getByRole("link", { name: "Create repository" }).click();
  await page.getByLabel("Name", { exact: true }).fill(repo);
  await page.getByLabel("Description", { exact: true }).fill("End-to-end test repository");
  await page.getByRole("button", { name: "Create repository" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(repo);
  await expect(page.getByRole("navigation", { name: "Repository sections" })).toBeVisible();

  await page.goto("/ui/users");
  await page.getByLabel("Username", { exact: true }).fill(dev);
  await page.getByLabel("Initial password").fill(devPassword);
  await page.getByRole("button", { name: "Add user" }).click();
  await expect(page.getByRole("heading", { level: 1, name: dev })).toBeVisible();

  await page.goto("/ui/groups");
  await page.getByLabel("Group name", { exact: true }).fill(group);
  await page.getByRole("button", { name: "Add group" }).click();
  await expect(page.getByRole("heading", { level: 1, name: group })).toBeVisible();
  await page.getByLabel("Members", { exact: true }).fill(dev);
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status")).toHaveText("Saved.");

  await page.goto("/ui/permissions");
  await page.getByRole("link", { name: "Add permission target" }).click();
  await page.getByLabel("Name", { exact: true }).fill(`${repo}-deploy`);
  await page.getByLabel("Repositories", { exact: true }).fill(repo);
  await page.getByRole("button", { name: "Add grant" }).click();
  await page.getByLabel("To a").selectOption("group");
  await page.getByLabel("Group name", { exact: true }).fill(group);
  await page.getByLabel("deploy (upload)").check();
  await page.getByRole("button", { name: "Add permission target" }).click();
  await expect(page.getByRole("heading", { level: 1, name: `${repo}-deploy` })).toBeVisible();

  await page.goto(`/ui/users/${dev}`);
  await expect(page.getByRole("table", { name: `Permissions of ${dev}` })).toContainText(repo);
});

test("a group member uploads through the portal and browses folders", async ({ page }) => {
  await signIn(page, dev, devPassword);
  await upload(page, "snapshots", ["app-1.tgz"]);
  await upload(page, "snapshots", ["app-2.tgz"]);
  await upload(page, "releases", ["app-1.0.tgz"]);

  await openRepo(page);
  const contents = page.getByRole("table", { name: `Contents of ${repo}` });
  await expect(contents.getByRole("link")).toHaveText(["releases/", "snapshots/"]);
  await contents.getByRole("link", { name: "snapshots/" }).click();
  await page.getByRole("link", { name: "app-1.tgz" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "app-1.tgz" })).toBeVisible();
  await expect(page.getByText(/by e2e-dev-/)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Scan results" })).toBeVisible();

  await page.goto("/ui/search?q=app-1");
  await expect(page.getByRole("table", { name: /Search results/ })).toContainText("snapshots/app-1.tgz");
});

test("cleanup rules: preview, save, run, then restore from the trash", async ({ page }) => {
  await signIn(page);
  await openRepo(page, "cleanup");

  await page.getByRole("button", { name: "Add rule" }).click();
  await page.getByRole("button", { name: "Add rule" }).click();
  const rules = page.locator("section.rule");
  const releases = rules.nth(0);
  await releases.getByLabel("Name", { exact: true }).fill("releases");
  await releases.getByLabel("Action", { exact: true }).selectOption("keep");
  await releases.getByLabel("Paths", { exact: true }).fill("releases/**");
  const snapshots = rules.nth(1);
  await snapshots.getByLabel("Name", { exact: true }).fill("snapshots");
  await snapshots.getByLabel("Paths", { exact: true }).fill("snapshots/**");
  await snapshots.getByLabel("Keep the newest versions").fill("1");
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();

  await page.getByRole("button", { name: "Preview" }).click();
  const candidates = page.getByRole("table", { name: "Artifacts the run would delete" });
  await expect(candidates.getByRole("row")).toHaveCount(2); // header and one artifact
  await expect(candidates).toContainText("snapshots/app-1.tgz");
  await expect(candidates).toContainText("older than the 1 newest versions");
  await expect(page.getByRole("table", { name: "Preview by rule" })).toContainText("keep forever");
  await expectAccessible(page);

  await page.getByRole("button", { name: "Save policy" }).click();
  await expect(page.getByRole("status").filter({ hasText: "saved" })).toBeVisible();
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByRole("status").filter({ hasText: "queued" })).toBeVisible();
  const history = page.getByRole("table", { name: "Cleanup runs" });
  await expect(async () => {
    await page.getByRole("button", { name: "Refresh" }).click();
    await expect(history).toContainText("succeeded", { timeout: 1000 });
  }).toPass({ timeout: 30_000 });
  await expect(history).toContainText("manual by admin");

  await openRepo(page, "trash");
  const trash = page.getByRole("table", { name: "Trash" });
  await expect(trash).toContainText("snapshots/app-1.tgz");
  await expect(trash).toContainText("rule snapshots");
  await trash.getByRole("checkbox", { name: /Select snapshots\/app-1\.tgz/ }).check();
  await page.getByRole("button", { name: "Restore selected (1)" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Restored" })).toHaveText("Restored 1.");
  await expect(page.getByText("The trash is empty.")).toBeVisible();

  await page.goto(`/ui/repositories/${repo}?path=snapshots/`);
  await expect(page.getByRole("link", { name: "app-1.tgz" })).toBeVisible();

  await page.goto("/ui/system/cleanup");
  await expect(page.getByRole("table", { name: "Cleanup policies" })).toContainText(repo);
});

test("export targets: configured in the form, the secret stays write-only, exports show their status", async ({
  page,
  request,
}) => {
  const files = `e2e-export-${run}`;
  await signIn(page);
  await page.goto("/ui/repositories/new");
  await page.getByLabel("Name", { exact: true }).fill(files);
  await page.getByRole("button", { name: "Add an export target" }).click();
  const target = page.getByRole("group", { name: "Export target new target" });
  await target.getByLabel("Bucket").fill("example-bucket");
  await target.getByLabel("Region").fill("eu-west-1");
  await target.getByLabel("Access key ID").fill("AKIDEXAMPLE");
  await target.getByLabel("Secret access key").fill("e2e-not-a-real-secret");
  // Nothing listens here, so the export stays pending and retries.
  await target.getByLabel("Endpoint").fill("http://127.0.0.1:9");
  await target.getByLabel("Target name").fill("mirror"); // last: the name is in the legend the locator matches
  await expectAccessible(page);
  await page.getByRole("button", { name: "Create repository" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(files);

  const stored = await (await api(request, "GET", `/api/v1/repositories/${files}`)).json();
  expect(stored.local.exportTargets[0].credentials).toMatchObject({
    accessKeyID: "AKIDEXAMPLE",
    secretAccessKeySet: true,
  });
  expect(JSON.stringify(stored)).not.toContain("e2e-not-a-real-secret");
  await page.goto(`/ui/repositories/${files}/settings`);
  const saved = page.getByRole("group", { name: "Export target mirror" });
  await expect(saved.getByLabel("Secret access key")).toHaveValue("");
  await expect(saved).toContainText("One is stored; leave empty to keep it.");

  await api(request, "PUT", `/generic/${files}/a/b.txt`, "exported");
  await page.goto(`/ui/repositories/${files}/exports`);
  await expect(page.getByText("Uploads are copied to mirror (s3).")).toBeVisible();
  await expect(async () => {
    await page.getByRole("button", { name: "Refresh" }).click();
    await expect(page.getByText(/^Last error/)).toContainText("mirror", { timeout: 1000 });
  }).toPass({ timeout: 30_000 });
  await expect(page.locator(".stat").filter({ hasText: "Pending" }).locator("dd")).toHaveText("1");
  await expect(page.getByRole("button", { name: "Retry failed exports" })).toBeDisabled();
  await expectAccessible(page);
  await api(request, "DELETE", `/api/v1/repositories/${files}`);
});

test("a blocked artifact is served once an exception request is approved", async ({
  page,
  browser,
  request,
}) => {
  const record = {
    id: advisory,
    aliases: [],
    modified: "2026-11-01T00:00:00Z",
    summary: `Remote code execution in ${pkg}`,
    database_specific: { severity: "CRITICAL" },
    affected: [
      {
        package: { ecosystem: "npm", name: pkg },
        ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }],
      },
    ],
  };
  const imported = await request.post("/api/v1/vulnerabilities/import?feed=npm", {
    headers: { ...asAdmin, "Content-Type": "application/zip" },
    data: zip({ [`${advisory}.json`]: JSON.stringify(record) }),
  });
  expect(imported.ok(), await imported.text()).toBeTruthy();
  const path = `npm/${pkg}-1.0.0.tgz`;
  const put = await request.put(`/generic/${repo}/${path}`, {
    headers: { ...asAdmin, "X-Stashyard-Package": `pkg:npm/${pkg}@1.0.0` },
    data: "tarball",
  });
  expect([201, 409]).toContain(put.status());
  await expect(async () => {
    expect((await request.get(`/generic/${repo}/${path}`, { headers: asAdmin })).status()).toBe(403);
  }).toPass({ timeout: 20_000 });

  await signIn(page);
  await page.goto("/ui/security/blocked");
  await expect(page.getByRole("table", { name: "Blocked downloads" })).toContainText(pkg);
  await page.goto(`/ui/repositories/${repo}/artifact?path=${encodeURIComponent(path)}`);
  await expect(page.getByText("blocked", { exact: true })).toBeVisible();
  await expect(page.getByRole("table", { name: "Vulnerabilities" })).toContainText(advisory);

  // The artifact page links to the SBOM of this version and of every version of the package.
  const sbomLinks = page.getByRole("link", { name: "CycloneDX" });
  await expect(sbomLinks).toHaveCount(2);
  const versionBOM = await request.get((await sbomLinks.first().getAttribute("href")) ?? "", {
    headers: asAdmin,
  });
  expect(versionBOM.ok(), await versionBOM.text()).toBeTruthy();
  const bom = (await versionBOM.json()) as {
    components: { purl: string }[];
    vulnerabilities: { id: string }[];
  };
  expect(bom.components.map((c) => c.purl)).toEqual([`pkg:npm/${pkg}@1.0.0`]);
  expect(bom.vulnerabilities.map((v) => v.id)).toEqual([advisory]);

  // The artifact page links to a request form pre-filled from the scan.
  await page.getByRole("link", { name: "Request an exception" }).click();
  await expect(page.getByLabel("Package URL")).toHaveValue(`pkg:npm/${pkg}`);
  await expect(page.getByLabel("Advisories")).toHaveValue(advisory);

  // A reader without scan-exception follows the link in the 403 message and requests an exception.
  const blocked = await request.get(`/generic/${repo}/${path}`, {
    headers: { Authorization: "Basic " + Buffer.from(`${dev}:${devPassword}`).toString("base64") },
  });
  expect(blocked.status()).toBe(403);
  const message = ((await blocked.json()) as { error: string }).error;
  const link = /request an exception: (\S+);/.exec(message)?.[1];
  expect(link, message).toContain("/ui/security/requests?");
  const devContext = await browser.newContext();
  const devPage = await devContext.newPage();
  await signIn(devPage, dev, devPassword);
  await devPage.goto("/ui/security");
  await expect(devPage.getByRole("link", { name: "Exception requests" })).toBeVisible();
  await expect(devPage.getByRole("link", { name: "Blocked downloads" })).toHaveCount(0);
  await devPage.goto(new URL(link ?? "").pathname + new URL(link ?? "").search);
  await expect(devPage.getByLabel("Repository", { exact: true })).toHaveValue(repo);
  await expect(devPage.getByLabel("Package URL")).toHaveValue(`pkg:npm/${pkg}`);
  await expect(devPage.getByLabel("Versions")).toHaveValue("1.0.0");
  await expect(devPage.getByLabel("Advisories")).toHaveValue(advisory);
  await devPage.getByLabel("Reason").fill("Not reachable in our build; upgrade tracked separately.");
  await devPage.getByRole("button", { name: "Submit request" }).click();
  await expect(devPage.getByRole("status").filter({ hasText: "submitted" })).toBeVisible();
  const mine = devPage
    .getByRole("table", { name: "Exception requests" })
    .getByRole("row")
    .filter({ hasText: pkg });
  await expect(mine).toContainText("pending");
  await expect(mine.getByRole("button", { name: /Approve/ })).toHaveCount(0);

  // An admin approves it; the exception is granted and the download is served.
  await page.goto("/ui/security/requests");
  const row = page
    .getByRole("table", { name: "Exception requests" })
    .getByRole("row")
    .filter({ hasText: pkg });
  await expect(row).toContainText(`requested by ${dev}`);
  await page.getByLabel("Note with your decision").fill("Approved until the upgrade lands.");
  await row.getByRole("button", { name: /Approve/ }).click();
  await expect(page.getByRole("status").filter({ hasText: "approved" })).toBeVisible();
  await page.goto("/ui/security/exceptions");
  await expect(page.getByRole("table", { name: "Exceptions" })).toContainText(`pkg:npm/${pkg} 1.0.0`);

  await expect(async () => {
    expect((await request.get(`/generic/${repo}/${path}`, { headers: asAdmin })).status()).toBe(200);
  }).toPass({ timeout: 20_000 });

  await devPage.reload();
  await devPage.getByLabel("Show").selectOption({ label: "All requests" });
  await expect(mine).toContainText("approved");
  await expect(mine).toContainText("Approved until the upgrade lands.");
  await devContext.close();
});

test("the Security overview charts blocked downloads per day, with the same numbers in a table", async ({
  page,
  request,
}) => {
  // The previous test blocked a download today, so today's count is at least one.
  const since = new Date(Math.floor(Date.now() / 86_400_000) * 86_400_000 - 29 * 86_400_000).toISOString();
  const summary = (await (
    await api(request, "GET", `/api/v1/vulnerabilities/events/summary?interval=day&since=${since}`)
  ).json()) as { buckets: { start: string; blocked: number }[] };
  const today = summary.buckets.at(-1)?.blocked ?? 0;
  expect(today).toBeGreaterThan(0);

  await signIn(page);
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto("/ui/security");
    const chart = page.getByRole("img", { name: "Blocked downloads per day, last 30 days" });
    await expect(chart).toBeVisible();
    await expect(page.locator(".chart-bars path").last()).toBeVisible();
    // The table lists the same days, newest first.
    const table = page.getByRole("table", { name: "Blocked downloads per day" });
    await expect(table.getByRole("row")).toHaveCount(31);
    await expect(table.getByRole("row").nth(1).getByRole("cell").last()).toHaveText(String(today));
    // The arrow keys read each day; the readout shows the same number.
    const day = page.getByRole("slider", { name: "Day" });
    await day.focus();
    await expect(day).toHaveAttribute("aria-valuetext", new RegExp(`: ${today} downloads? blocked$`));
    await expect(page.locator(".chart-tip")).toContainText(`${today} download`);
    await expectAccessible(page);
  }
  await page.getByRole("radio", { name: "Last 7 days" }).check();
  await expect(page.getByRole("img", { name: "Blocked downloads per day, last 7 days" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Blocked downloads per day" }).getByRole("row")).toHaveCount(
    8,
  );
  await page.emulateMedia({ colorScheme: null });
});

test("uploads follow each format: a Helm chart is published, npm points to its client", async ({
  page,
  request,
}) => {
  const charts = `e2e-charts-${run}`;
  const npm = `e2e-npm-${run}`;
  await api(request, "POST", "/api/v1/repositories", { name: charts, format: "helm", kind: "local" });
  await api(request, "POST", "/api/v1/repositories", { name: npm, format: "npm", kind: "local" });
  await signIn(page);

  await page.goto(`/ui/repositories/${charts}/upload`);
  await expect(page.getByLabel("Folder")).toHaveCount(0); // the chart names its own place
  await page.getByLabel("Files").setInputFiles({
    name: "e2e-chart-1.2.3.tgz",
    mimeType: "application/gzip",
    buffer: tgz({
      "e2e-chart/Chart.yaml":
        "apiVersion: v2\nname: e2e-chart\nversion: 1.2.3\ndescription: from the portal\n",
      "e2e-chart/values.yaml": "replicas: 1\n",
    }),
  });
  await page.getByRole("button", { name: "Upload", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "uploaded" })).toHaveText("1 of 1 uploaded.");
  const index = await request.get(`/helm/${charts}/index.yaml`, { headers: asAdmin });
  expect(await index.text()).toContain("e2e-chart-1.2.3.tgz");

  // A file the format does not take is refused before anything is sent.
  await page
    .getByLabel("Files")
    .setInputFiles({ name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("x") });
  await page.getByRole("button", { name: "Upload", exact: true }).click();
  // Checked before sending: under the file field, which gets focus.
  await expect(page.getByLabel("Files")).toHaveAccessibleDescription(/notes\.txt is not a \.tgz file/);
  await expect(page.getByLabel("Files")).toBeFocused();

  await page.goto(`/ui/repositories/${npm}/upload`);
  await expect(page.getByText("published with npm publish")).toBeVisible();
  await expect(page.getByRole("button", { name: "Upload", exact: true })).toHaveCount(0);
  await page.getByRole("link", { name: "Set me up" }).last().click();
  await expect(page).toHaveURL(new RegExp(`/ui/repositories/${npm}/setup$`));
});

test("sign-in with OIDC", async ({ page }) => {
  await page.goto("/ui/");
  await page.getByRole("link", { name: "Keycloak (OIDC)" }).click();
  await page.getByLabel("Username or email").fill("olivia");
  await page.getByLabel("Password", { exact: true }).fill("olivia-e2e-password");
  await page.getByRole("button", { name: "Sign In" }).click();
  await expect(
    page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "olivia" }),
  ).toBeVisible();
});

test("sign-in with SAML", async ({ page }) => {
  await page.goto("/ui/");
  await page.getByRole("link", { name: "Keycloak (SAML)" }).click();
  await page.getByLabel("Username or email").fill("sam");
  await page.getByLabel("Password", { exact: true }).fill("sam-e2e-password");
  await page.getByRole("button", { name: "Sign In" }).click();
  await expect(
    page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "sam" }),
  ).toBeVisible();
});

test("pages are accessible in light and dark themes", async ({ page }) => {
  await signIn(page);
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const path of [
      "/ui/repositories",
      `/ui/repositories/${repo}`,
      `/ui/repositories/${repo}/cleanup`,
      `/ui/repositories/${repo}/settings`,
      `/ui/repositories/${repo}/webhooks`,
      "/ui/security",
      "/ui/security/requests",
      "/ui/security/exceptions",
      "/ui/system/storage",
      "/ui/system/webhooks",
      "/ui/users",
      "/ui/ci-trust",
      "/ui/tokens",
    ]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await expect(page.getByText("Loading…")).toHaveCount(0);
      await expectAccessible(page);
    }
  }
});

test("a theme chosen against the system applies before the first paint and stays accessible", async ({
  page,
}) => {
  await signIn(page);
  for (const [system, chosen] of [
    ["light", "dark"],
    ["dark", "light"],
  ] as const) {
    await page.emulateMedia({ colorScheme: system });
    await page.evaluate((t) => localStorage.setItem("stashyard.theme", t), chosen);
    // public/theme-init.js sets data-theme while the document loads, before the app bundle runs.
    await page.goto("/ui/repositories", { waitUntil: "commit" });
    await expect(page.locator("html")).toHaveAttribute("data-theme", chosen);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.getByText("Loading…")).toHaveCount(0);
    await expectAccessible(page);
  }
  await page.evaluate(() => localStorage.removeItem("stashyard.theme"));
});

test("phone layout collapses the menu, and sign-out works", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page);
  const menu = page.getByRole("button", { name: "Menu", exact: true });
  const repositories = page
    .getByRole("navigation", { name: "Main" })
    .getByRole("link", { name: "Repositories", exact: true });
  await expect(menu).toHaveAttribute("aria-expanded", "false");
  await expect(repositories).toBeHidden();

  // The drawer is a modal dialog: Tab stays inside it, and Escape or the close button returns focus to Menu.
  const drawer = page.getByRole("dialog", { name: "Navigation" });
  await menu.click();
  await expect(drawer).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(drawer.locator(":focus")).toHaveCount(1);
  await expectAccessible(page);
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(menu).toBeFocused();
  await expect(menu).toHaveAttribute("aria-expanded", "false");
  await menu.click();
  await drawer.getByRole("button", { name: "Close navigation" }).click();
  await expect(drawer).toBeHidden();
  await expect(menu).toBeFocused();

  await menu.click();
  await repositories.click();
  await expect(page.getByRole("heading", { level: 1, name: "Repositories" })).toBeVisible();
  await expect(menu).toHaveAttribute("aria-expanded", "false");
  await expect(repositories).toBeHidden();
  await page.getByRole("button", { name: "Account menu" }).click();
  await expect(page.getByRole("group", { name: "Theme" }).getByRole("menuitemradio")).toHaveCount(3);
  await expectAccessible(page);
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
});
