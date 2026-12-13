// SPDX-License-Identifier: Apache-2.0
// Saving a remote repository's settings in the portal keeps the settings it does not change: the API replaces the
// whole configuration on update, so the form must send back the cloud identity, file hosts and checksum database
// keys it loaded.

import { expect, test, type Page } from "@playwright/test";
import { api, run, signIn } from "./helpers";

// A verifier key in GOSUMDB form, generated for this test (golang.org/x/mod/sumdb/note.GenerateKey).
const sumdbKey = "sum.example.org+4bf0d741+AY8t9BYU4jvgBP1v1IoidM93UfvMNQZFlQqNFNlCbFba";

const cases = [
  {
    name: `e2e-ecr-${run}`,
    format: "docker",
    remote: {
      url: "https://123456789012.dkr.ecr.eu-west-1.amazonaws.com",
      offline: true,
      fileHosts: ["blobs.example.org"],
      cloudAuth: { type: "ecr", region: "eu-west-1", roleARN: "arn:aws:iam::123456789012:role/pull" },
    },
  },
  {
    name: `e2e-go-${run}`,
    format: "go",
    remote: {
      url: "https://proxy.example.org",
      offline: true,
      fileHosts: ["sum.example.org"],
      sumdbKeys: [sumdbKey],
    },
  },
];

async function editDescription(page: Page, name: string) {
  await page.goto(`/ui/repositories/${name}/settings`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(name);
  await page.getByLabel("Description", { exact: true }).fill("Edited in the portal");
  await page.getByRole("button", { name: "Save settings" }).click();
  await expect(page.getByText("Saved.")).toBeVisible();
}

test("saving a remote repository's settings keeps what the form did not change", async ({
  page,
  request,
}) => {
  for (const c of cases) {
    await api(request, "POST", "/api/v1/repositories", {
      name: c.name,
      format: c.format,
      kind: "remote",
      anonymousRead: false,
      remote: c.remote,
    });
  }
  await signIn(page);
  for (const c of cases) {
    await editDescription(page, c.name);
    const got = await (await api(request, "GET", `/api/v1/repositories/${c.name}`)).json();
    expect(got.description).toBe("Edited in the portal");
    expect(got.remote).toMatchObject(c.remote);
    await api(request, "DELETE", `/api/v1/repositories/${c.name}`);
  }
});
