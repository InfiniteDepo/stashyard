// SPDX-License-Identifier: Apache-2.0
// Webhooks in the portal: a repository's Webhooks tab against a receiver this test runs, the one-time secret, an
// edit that changes the URL (which needs a new secret), the delivery log with redelivery, deletion, the global
// webhooks page, and that people who may not manage a repository see no Webhooks tab. The receiver listens in the
// Playwright container; test/e2e/stashyard.yaml allows the compose network's addresses for webhooks.

import { createHmac } from "node:crypto";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import { networkInterfaces } from "node:os";
import { expect, test, type Page } from "@playwright/test";
import { api, asAdmin, expectAccessible, run, signIn } from "./helpers";

const repo = `e2e-hooks-${run}`;
const viewer = `e2e-hook-viewer-${run}`;
const manager = `e2e-hook-manager-${run}`;
const password = "e2e-hooks-password-1";

interface Received {
  path: string;
  headers: IncomingHttpHeaders;
  body: string;
}

let server: Server;
let port = 0;
const received: Received[] = [];

/** This container's address on the compose network, where the Stashyard nodes reach the receiver. */
function ownAddress(): string {
  for (const list of Object.values(networkInterfaces())) {
    for (const a of list ?? []) if (a.family === "IPv4" && !a.internal) return a.address;
  }
  throw new Error("no network address for the webhook receiver");
}

const receiver = (path: string) => `http://${ownAddress()}:${port}${path}`;

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      received.push({ path: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString() });
      res.writeHead(204).end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "0.0.0.0", resolve));
  const addr = server.address();
  port = typeof addr === "object" && addr ? addr.port : 0;
  await api(request, "POST", "/api/v1/repositories", { name: repo, format: "generic", kind: "local" });
  for (const username of [viewer, manager])
    await api(request, "POST", "/api/v1/users", { username, password });
  await api(request, "POST", "/api/v1/permissions", {
    name: `${repo}-access`,
    repositories: [repo],
    grants: [
      { user: viewer, actions: ["read"] },
      { user: manager, actions: ["manage"] },
    ],
  });
});

test.afterAll(async ({ request }) => {
  await request.fetch(`/api/v1/permissions/${repo}-access`, { method: "DELETE", headers: asAdmin });
  await request.fetch(`/api/v1/repositories/${repo}`, { method: "DELETE", headers: asAdmin });
  await new Promise((resolve) => server.close(resolve));
});

/** The signature the receiver expects, as docs/how-to/webhooks.md computes it. */
function signature(secret: string, r: Received): string {
  const signed = `${String(r.headers["x-stashyard-timestamp"])}.${String(r.headers["x-stashyard-delivery"])}.${r.body}`;
  return "sha256=" + createHmac("sha256", secret).update(signed).digest("hex");
}

async function openTab(page: Page, query = "") {
  await page.goto(`/ui/repositories/${repo}/webhooks${query}`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(repo);
}

test("a repository webhook: one-time secret, signed deliveries, URL change, redelivery and deletion", async ({
  page,
  request,
}) => {
  await signIn(page);
  await openTab(page);
  await expect(page.getByText("No webhooks yet.")).toBeVisible();
  await page.getByRole("link", { name: "Add webhook" }).click();
  await expect(page.getByRole("heading", { name: "Add a webhook" })).toBeFocused();
  // user.disabled is for global webhooks only.
  await expect(page.getByRole("checkbox", { name: "user.disabled" })).toHaveCount(0);

  // The server's address rules show on the URL field.
  const url = page.getByLabel("URL", { exact: true });
  await url.fill("https://192.0.2.10/hooks");
  await page.getByRole("checkbox", { name: "artifact.uploaded" }).check();
  await page.getByRole("button", { name: "Create webhook" }).click();
  await expect(url).toHaveAttribute("aria-invalid", "true");
  await expect(url).toHaveAccessibleDescription(/address not allowed for webhooks: 192\.0\.2\.10/i);
  await expect(url).toBeFocused();
  await url.fill("https://2130706433/hooks");
  await page.getByRole("button", { name: "Create webhook" }).click();
  await expect(url).toHaveAccessibleDescription(/dotted-decimal IPv4 address/);
  await expectAccessible(page);

  // No secret given: Stashyard generates one and shows it once.
  await url.fill(receiver("/first"));
  await page.getByLabel("Description", { exact: true }).fill("e2e receiver");
  await page.getByRole("button", { name: "Create webhook" }).click();
  const dialog = page.getByRole("dialog", { name: "Copy the webhook's secret" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("You won't see it again");
  const secretField = dialog.getByLabel("Signing secret");
  await expect(secretField).toBeFocused();
  const secret = await secretField.inputValue();
  expect(secret).toMatch(/^[0-9a-f]{64}$/);
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await expectAccessible(page);
  }
  await page.emulateMedia({ colorScheme: "light" });
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  const created = page.getByText(`Created the webhook to ${receiver("/first")}.`);
  await expect(created).toBeVisible();
  await expect(page.locator(".result-box")).toBeFocused();
  // Gone from the page, and never returned by the API.
  await expect(page.locator("body")).not.toContainText(secret);
  const listed = await (await api(request, "GET", `/api/v1/repositories/${repo}/webhooks`)).json();
  expect(JSON.stringify(listed)).not.toContain(secret);

  // An upload is delivered, signed with that secret.
  await api(request, "PUT", `/generic/${repo}/a/first.txt`, "hello");
  await expect.poll(() => received.filter((r) => r.path === "/first").length, { timeout: 30_000 }).toBe(1);
  const first = received.find((r) => r.path === "/first") as Received;
  expect(first.headers["x-stashyard-event"]).toBe("artifact.uploaded");
  expect(first.headers["x-stashyard-signature-256"]).toBe(signature(secret, first));
  await expect(async () => {
    await openTab(page);
    await expect(page.getByRole("row", { name: /first/ }).getByText("succeeded")).toBeVisible({
      timeout: 1000,
    });
  }).toPass({ timeout: 30_000 });

  // A new URL needs a new secret: the form says so before the server has to.
  await page.getByRole("link", { name: `Edit ${receiver("/first")}` }).click();
  await expect(page.getByRole("heading", { name: "Edit webhook" })).toBeFocused();
  await url.fill(receiver("/second"));
  const newSecret = page.getByLabel("Secret (required)");
  await expect(newSecret).toHaveAttribute("required", "");
  await page.getByRole("button", { name: "Save webhook" }).click();
  await expect(newSecret).toHaveAttribute("aria-invalid", "true");
  await expect(newSecret).toHaveAccessibleDescription(/Changing the URL needs a new secret/);
  await expect(newSecret).toBeFocused();
  await expectAccessible(page);
  const rotated = "e2e-rotated-secret-" + run;
  await newSecret.fill(rotated);
  await page.getByRole("button", { name: "Save webhook" }).click();
  await expect(page.getByText(`Saved the webhook to ${receiver("/second")}.`)).toBeVisible();

  await api(request, "PUT", `/generic/${repo}/a/second.txt`, "again");
  await expect.poll(() => received.filter((r) => r.path === "/second").length, { timeout: 30_000 }).toBe(1);
  const second = received.find((r) => r.path === "/second") as Received;
  expect(second.headers["x-stashyard-signature-256"]).toBe(signature(rotated, second));

  // The delivery log, and a redelivery of a finished delivery.
  await page.getByRole("link", { name: `Deliveries of ${receiver("/second")}` }).click();
  await expect(page.getByRole("heading", { name: "Deliveries" })).toBeFocused();
  const log = page.getByRole("region", { name: `Deliveries to ${receiver("/second")}` });
  await expect(async () => {
    await page.getByRole("button", { name: "Refresh" }).click();
    await expect(log.getByRole("row")).toHaveCount(3, { timeout: 1000 }); // header and two deliveries
    await expect(log.getByText("succeeded")).toHaveCount(2, { timeout: 1000 });
  }).toPass({ timeout: 30_000 });
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await expectAccessible(page);
  }
  await page.emulateMedia({ colorScheme: "light" });
  await log
    .getByRole("button", { name: /^Redeliver delivery/ })
    .first()
    .click();
  await expect(page.getByText(/^Queued delivery \d+ again, as delivery \d+\.$/)).toBeVisible();
  await expect.poll(() => received.filter((r) => r.path === "/second").length, { timeout: 30_000 }).toBe(2);

  // Deleting asks first, then focuses the result.
  await page.getByRole("link", { name: "Back to the webhooks" }).click();
  page.once("dialog", (d) => void d.dismiss());
  await page.getByRole("button", { name: `Delete ${receiver("/second")}` }).click();
  await expect(page.getByRole("button", { name: `Delete ${receiver("/second")}` })).toBeVisible();
  page.once("dialog", (d) => void d.accept());
  await page.getByRole("button", { name: `Delete ${receiver("/second")}` }).click();
  await expect(page.getByText(`Deleted the webhook to ${receiver("/second")}.`)).toBeVisible();
  await expect(page.locator(".result-box")).toBeFocused();
  await expect(page.getByText("No webhooks yet.")).toBeVisible();
});

test("global webhooks are for administrators, and the Webhooks tab for repository managers", async ({
  page,
  browser,
}) => {
  await signIn(page);
  await page.goto("/ui/system/webhooks");
  await expect(page.getByRole("heading", { name: "Global webhooks" })).toBeVisible();
  await page.getByRole("link", { name: "Add webhook" }).click();
  await expect(page.getByRole("heading", { name: "Add a global webhook" })).toBeFocused();
  await expect(page.getByRole("checkbox", { name: "user.disabled" })).toBeVisible();
  await page.getByLabel("URL", { exact: true }).fill(receiver("/global"));
  await page.getByRole("checkbox", { name: "All events, including ones added later" }).check();
  await expect(page.getByRole("checkbox", { name: "user.disabled" })).toBeDisabled();
  await page.getByLabel("Secret", { exact: true }).fill("e2e-global-secret-" + run);
  await page.getByRole("button", { name: "Create webhook" }).click();
  // A secret was given, so there is nothing to show once.
  await expect(page.getByText(`Created the webhook to ${receiver("/global")}.`)).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  const row = page.getByRole("row", { name: /\/global/ });
  await expect(row).toContainText("all events");
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await expectAccessible(page);
  }
  page.once("dialog", (d) => void d.accept());
  await page.getByRole("button", { name: `Delete ${receiver("/global")}` }).click();
  await expect(page.getByText(`Deleted the webhook to ${receiver("/global")}.`)).toBeVisible();

  // A manager of the repository who is not an administrator gets the Webhooks tab; a reader does not, and neither
  // gets the global page.
  for (const [user, tab] of [
    [manager, 1],
    [viewer, 0],
  ] as const) {
    const ctx = await browser.newContext();
    const other = await ctx.newPage();
    await signIn(other, user, password);
    await other.goto(`/ui/repositories/${repo}`);
    const sections = other.getByRole("navigation", { name: "Repository sections" });
    await expect(sections.getByRole("link", { name: "Browse" })).toBeVisible();
    if (tab) await expect(sections.getByRole("link", { name: "Webhooks" })).toBeVisible();
    else {
      // The tab appears once the server has answered; give it the time it would take.
      await other.waitForLoadState("networkidle");
      await expect(sections.getByRole("link", { name: "Webhooks" })).toHaveCount(0);
    }
    await other.goto("/ui/system/webhooks");
    await expect(other.getByRole("heading", { name: "Admins only" })).toBeVisible();
    await ctx.close();
  }
});
