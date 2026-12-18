// SPDX-License-Identifier: Apache-2.0
// Overwrite rules in a local repository's settings: an ordered list the portal edits (add, reorder, remove), saved
// with the settings the form does not show, and enforced on uploads.

import { expect, test } from "@playwright/test";
import { api, asAdmin, expectAccessible, run, signIn } from "./helpers";

test("editing a repository's overwrite rules in the portal changes what uploads may replace", async ({
  page,
  request,
}) => {
  const name = `e2e-overwrite-${run}`;
  await api(request, "POST", "/api/v1/repositories", {
    name,
    format: "generic",
    kind: "local",
    anonymousRead: false,
    local: {
      allowOverwrite: false,
      overwriteRules: [{ pattern: "releases/**", allow: false }],
      quota: { softArtifacts: 1000 }, // not shown in the form: kept
    },
  });
  const upload = (path: string, body: string) =>
    request.fetch(`/generic/${name}/${path}`, { method: "PUT", headers: asAdmin, data: body });

  await signIn(page);
  await page.goto(`/ui/repositories/${name}/settings`);
  await expect(page.getByLabel("Pattern of rule 1")).toHaveValue("releases/**");
  await expect(page.getByLabel("Uploads to rule 1")).toHaveValue("deny");

  // A bad pattern is refused with the server's message, and nothing is saved.
  await page.getByRole("button", { name: "Add an overwrite rule" }).click();
  await page.getByLabel("Pattern of rule 2").fill("**.zip");
  await page.getByRole("button", { name: "Save settings" }).click();
  // The server names the field, so its message is under the pattern, which gets focus.
  const pattern = page.getByLabel("Pattern of rule 2");
  await expect(pattern).toHaveAttribute("aria-invalid", "true");
  await expect(pattern).toBeFocused();
  await expect(pattern).toHaveAccessibleDescription(/overwriteRules\[1\].*\*\* must be a whole path segment/);

  // nightly/** may overwrite, moved first; a scratch rule is added and removed again.
  await page.getByLabel("Pattern of rule 2").fill("nightly/**");
  await page.getByLabel("Uploads to rule 2").selectOption("allow");
  await page.getByRole("button", { name: "Move rule 2 up" }).click();
  await page.getByRole("button", { name: "Add an overwrite rule" }).click();
  await page.getByLabel("Pattern of rule 3").fill("scratch/**");
  await page.getByRole("button", { name: "Remove rule 3" }).click();
  await page.getByRole("button", { name: "Save settings" }).click();
  await expect(page.getByText("Saved.")).toBeVisible();

  const got = await (await api(request, "GET", `/api/v1/repositories/${name}`)).json();
  expect(got.local).toEqual({
    allowOverwrite: false,
    overwriteRules: [
      { pattern: "nightly/**", allow: true },
      { pattern: "releases/**", allow: false },
    ],
    quota: { softArtifacts: 1000 },
  });

  // The rules decide on uploads; the same content again is always fine.
  for (const [path, second, want] of [
    ["nightly/build.zip", "build 2", 201],
    ["releases/app-1.0.zip", "changed", 409],
    ["other/file.txt", "changed", 409], // no rule: allowOverwrite (false)
  ] as const) {
    expect((await upload(path, "first")).status()).toBe(201);
    expect((await upload(path, second)).status(), path).toBe(want);
  }

  // After a reload the saved order is shown.
  await page.reload();
  await expect(page.getByLabel("Pattern of rule 1")).toHaveValue("nightly/**");
  await expect(page.getByLabel("Uploads to rule 1")).toHaveValue("allow");
  await expect(page.getByLabel("Pattern of rule 2")).toHaveValue("releases/**");
  await expectAccessible(page);
  await api(request, "DELETE", `/api/v1/repositories/${name}`);
});
