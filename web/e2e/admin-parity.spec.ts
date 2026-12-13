// SPDX-License-Identifier: Apache-2.0
// Admin tasks the portal shares with the CLI, the API and config as code (requirements §7.1): keyless CI trust rules
// (create with field checks, edit, delete), and a service account's API keys managed by a member of its owner group
// (create and rotate, each secret shown once and working; someone outside the group is refused).

import { expect, test, type Page } from "@playwright/test";
import { api, asAdmin, expectAccessible, run, signIn } from "./helpers";

const group = `e2e-bots-${run}`;
const account = `e2e-publisher-${run}`;
const member = `e2e-member-${run}`;
const outsider = `e2e-outsider-${run}`;
const password = "e2e-parity-password-1";
const ruleName = `e2e-rule-${run}`;

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  for (const username of [member, outsider])
    await api(request, "POST", "/api/v1/users", { username, password });
  await api(request, "POST", "/api/v1/groups", {
    name: group,
    description: "",
    externalNames: [],
    members: [member],
  });
  await api(request, "POST", "/api/v1/users", { username: account, kind: "service", ownerGroup: group });
});

test.afterAll(async ({ request }) => {
  await request.fetch(`/api/v1/ci-trust/${ruleName}`, { method: "DELETE", headers: asAdmin });
  for (const u of [account, member, outsider])
    await request.fetch(`/api/v1/users/${u}`, { method: "DELETE", headers: asAdmin });
  await request.fetch(`/api/v1/groups/${group}`, { method: "DELETE", headers: asAdmin });
});

async function bothThemes(page: Page) {
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await expectAccessible(page);
  }
  await page.emulateMedia({ colorScheme: null });
}

test("CI trust rules: create with field checks, edit and delete", async ({ page, request }) => {
  await signIn(page);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "CI trust" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "CI trust" })).toBeVisible();
  await expect(page.getByText("Loading…")).toHaveCount(0);
  await bothThemes(page);

  await page.getByRole("link", { name: "Add trust rule" }).click();
  await expect(page.getByRole("heading", { name: "Add a trust rule" })).toBeFocused();
  // Nothing filled in: the first field in error gets focus, and each says what is wrong.
  await page.getByRole("button", { name: "Create trust rule" }).click();
  const name = page.getByLabel("Name", { exact: true });
  await expect(name).toHaveAttribute("aria-invalid", "true");
  await expect(name).toBeFocused();
  await expect(page.getByLabel("Issuer")).toHaveAccessibleDescription(/https URL/);
  await expect(page.getByLabel("Claim patterns")).toHaveAccessibleDescription(/at least one claim pattern/);
  await bothThemes(page);

  await name.fill(ruleName);
  await page.getByLabel("Issuer").fill("https://token.actions.githubusercontent.com");
  await page.getByLabel("Audience").fill("https://registry.example.org");
  await page.getByLabel("Claim patterns").fill("repository=example-org/example-repo\nref=refs/heads/main");
  await page.getByLabel("Service account").selectOption(account);
  await page.getByLabel("Limit the key to repositories").fill("libs-release");
  await page.getByLabel("Read-only key").check();
  await page.getByRole("button", { name: "Create trust rule" }).click();
  await expect(page.getByText(`Created the trust rule ${ruleName}.`)).toBeVisible();
  const row = page.getByRole("row", { name: new RegExp(ruleName) });
  await expect(row).toContainText("ref = refs/heads/main");
  await expect(row).toContainText(account);
  await expect(row).toContainText("read-only");
  await expect(row).toContainText("for 1h");

  // What the portal saved is what the API and the CLI see.
  const saved = (await (await api(request, "GET", `/api/v1/ci-trust/${ruleName}`)).json()) as {
    claims: Record<string, string>;
    serviceAccount: string;
    repositories: string[];
    readOnly: boolean;
    tokenLifetime: string;
  };
  expect(saved).toMatchObject({
    claims: { repository: "example-org/example-repo", ref: "refs/heads/main" },
    serviceAccount: account,
    repositories: ["libs-release"],
    readOnly: true,
    tokenLifetime: "1h0m0s",
  });

  // Edit: the name is fixed; a lifetime out of range is caught before sending.
  await row.getByRole("link", { name: `Edit ${ruleName}` }).click();
  await expect(page.getByRole("heading", { name: `Edit trust rule ${ruleName}` })).toBeFocused();
  await expect(page.getByLabel("Name", { exact: true })).toHaveCount(0);
  const lifetime = page.getByLabel("Key lifetime");
  await expect(lifetime).toHaveValue("1h");
  await lifetime.fill("13h");
  await page.getByRole("button", { name: "Save trust rule" }).click();
  await expect(lifetime).toBeFocused();
  await expect(lifetime).toHaveAccessibleDescription(/1m to 12h/);
  await lifetime.fill("30m");
  await page.getByRole("button", { name: "Save trust rule" }).click();
  await expect(page.getByText(`Saved the trust rule ${ruleName}.`)).toBeVisible();
  await expect(page.getByRole("row", { name: new RegExp(ruleName) })).toContainText("for 30m");

  page.once("dialog", (d) => void d.accept());
  await page.getByRole("button", { name: `Delete ${ruleName}` }).click();
  await expect(page.getByText(`Deleted the trust rule ${ruleName}.`)).toBeVisible();
  await expect(page.getByRole("row", { name: new RegExp(ruleName) })).toHaveCount(0);
  const gone = await request.fetch(`/api/v1/ci-trust/${ruleName}`, { headers: asAdmin });
  expect(gone.status()).toBe(404);
});

test("a member of the owner group creates and rotates a service account's keys", async ({
  page,
  request,
}) => {
  await signIn(page, member, password);
  await page.goto("/ui/tokens");
  await page.getByRole("link", { name: `API keys of ${account}` }).click();
  await expect(page.getByRole("heading", { level: 1, name: `API keys of ${account}` })).toBeVisible();
  await expect(page.getByText("No API keys.")).toBeVisible();

  await page.getByLabel("Name", { exact: true }).fill("pipeline");
  await page.getByLabel("Expires").selectOption("30");
  await page.getByRole("button", { name: "Create key" }).click();
  const notice = page.getByRole("status").filter({ hasText: "it is not shown again" });
  await expect(notice).toContainText("pipeline");
  const secret = (await notice.locator("code").textContent()) ?? "";
  expect(secret).toMatch(/^sy_/);
  await expect(page.getByRole("row", { name: /pipeline/ })).toBeVisible();
  await bothThemes(page);

  // The key belongs to the service account and works.
  const me = await request.fetch("/api/v1/auth/me", { headers: { Authorization: `Bearer ${secret}` } });
  expect(me.status()).toBe(200);
  expect(((await me.json()) as { username: string }).username).toBe(account);

  page.once("dialog", (d) => void d.accept());
  await page
    .getByRole("row", { name: /pipeline/ })
    .getByRole("button", { name: /Rotate/ })
    .click();
  await expect(notice.locator("code")).not.toHaveText(secret);
  const rotated = (await notice.locator("code").textContent()) ?? "";
  expect(rotated).toMatch(/^sy_/);
  const old = await request.fetch("/api/v1/auth/me", { headers: { Authorization: `Bearer ${secret}` } });
  expect(old.status()).toBe(401);
  const now = await request.fetch("/api/v1/auth/me", { headers: { Authorization: `Bearer ${rotated}` } });
  expect(now.status()).toBe(200);
});

test("someone outside the owner group is refused", async ({ page }) => {
  await signIn(page, outsider, password);
  await page.goto("/ui/tokens");
  await expect(page.getByRole("heading", { level: 1, name: "API keys" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Service accounts" })).toHaveCount(0);
  await page.goto(`/ui/tokens?serviceAccount=${account}`);
  await expect(page.getByRole("alert")).toContainText(
    `only members of ${group} manage the keys of ${account}`,
  );
  await expect(page.getByRole("button", { name: "Create key" })).toHaveCount(0);
  await bothThemes(page);
});
