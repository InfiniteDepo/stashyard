// SPDX-License-Identifier: Apache-2.0
// The repository form shows each format's own settings from one table (src/formatFeatures.ts). The server describes
// the same for every format it registers (GET /api/v1/formats/{name}): the table must agree with it, and the form
// must render from it.

import { expect, test } from "@playwright/test";
import { formatFeatures } from "../src/formatFeatures";
import { api, signIn } from "./helpers";

test("the portal's format features are the server's", async ({ request }) => {
  const info = await (await api(request, "GET", "/api/v1/system/info")).json();
  expect(info.formats.length).toBeGreaterThan(0);
  for (const name of info.formats as string[]) {
    const d = await (await api(request, "GET", `/api/v1/formats/${name}`)).json();
    const want = Object.hasOwn(formatFeatures, name) ? formatFeatures[name] : undefined;
    expect(d.features, name).toEqual(want?.features ?? []);
    expect(d.distribution, name).toEqual(want?.distribution);
  }
  for (const name of Object.keys(formatFeatures)) expect(info.formats).toContain(name);
});

test("the repository form shows the settings of the chosen format", async ({ page }) => {
  await signIn(page);
  await page.goto("/ui/repositories/new");
  const format = page.getByLabel("Format", { exact: true });
  const kind = page.getByLabel("Kind", { exact: true });

  await format.selectOption("maven");
  await expect(page.getByLabel("Versions", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Distribution", { exact: true })).toHaveCount(0);
  await format.selectOption("npm");
  await expect(page.getByLabel("Versions", { exact: true })).toHaveCount(0);

  await format.selectOption("generic");
  await expect(page.getByRole("group", { name: "Export targets" })).toBeVisible();

  await format.selectOption("apk");
  const distribution = page.getByLabel("Distribution", { exact: true });
  await expect(distribution).toHaveAttribute("placeholder", "alpine:v3.18");
  await expect(page.getByText("checked without it")).toBeVisible();
  await format.selectOption("rpm");
  await expect(distribution).toHaveAttribute("placeholder", "rocky:9");

  await kind.selectOption("remote");
  await format.selectOption("docker");
  await expect(page.getByLabel("Registry credentials from", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Checksum database keys", { exact: true })).toHaveCount(0);
  await format.selectOption("go");
  await expect(page.getByLabel("Checksum database keys", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Registry credentials from", { exact: true })).toHaveCount(0);
});
