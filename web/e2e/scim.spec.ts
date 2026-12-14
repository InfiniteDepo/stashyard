// SPDX-License-Identifier: Apache-2.0
// SCIM provisioning against Keycloak's SAML identity provider (docs/how-to/scim.md): an admin creates a SCIM token
// in the portal, a SCIM client (this test) provisions the realm's user scimuser with a differently cased userName,
// and their SAML sign-in (matched by the username attribute, scimUserNameAttribute in test/e2e/stashyard.yaml) lands
// on the account SCIM created rather than a new one. Deactivation through SCIM then ends the session; one that
// arrives while an admin has the user disabled is explained on the user page and applies when the admin enables
// them; and deletion leaves the account restorable for the next run against the same stack.

import { expect, test, type APIRequestContext } from "@playwright/test";
import { api, expectAccessible, signIn } from "./helpers";

const provider = "keycloak-saml";
const user = "scimuser";

function scim(secret: string) {
  return { Authorization: `Bearer ${secret}`, "Content-Type": "application/scim+json" };
}

async function scimCall(
  request: APIRequestContext,
  secret: string,
  method: string,
  path: string,
  data?: unknown,
) {
  return request.fetch(`/scim/v2${path}`, { method, headers: scim(secret), data });
}

test("a user SCIM provisions signs in with SAML to the same account", async ({ page, request, browser }) => {
  // The admin creates a token for the SAML provider in the portal; its secret is shown once.
  await signIn(page);
  await page.goto("/ui/scim");
  await page.getByLabel("Provider").selectOption(provider);
  await page.getByLabel(/^Name/).fill("e2e");
  await page.getByRole("button", { name: "Create token" }).click();
  const secret = (await page.locator("pre code").textContent())?.trim() ?? "";
  expect(secret).toMatch(/^syscim_/);
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await expectAccessible(page);
  }

  // The token works only at /scim/v2, and only for that provider's users.
  expect(
    (await request.fetch("/api/v1/auth/me", { headers: { Authorization: `Bearer ${secret}` } })).status(),
  ).toBe(401);
  const created = await scimCall(request, secret, "POST", "/Users", {
    schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
    userName: "ScimUser",
    displayName: "SCIM User",
    emails: [{ value: "scimuser@example.com", primary: true }],
    active: true,
  });
  expect(created.status(), await created.text()).toBe(201);
  const id = ((await created.json()) as { id: string }).id;

  // The SAML sign-in (NameID scimuser) binds to the provisioned account.
  const context = await browser.newContext();
  const sso = await context.newPage();
  await sso.goto("/ui/");
  await sso.getByRole("link", { name: "Keycloak (SAML)" }).click();
  await sso.getByLabel("Username or email").fill(user);
  await sso.getByLabel("Password", { exact: true }).fill("scimuser-e2e-password");
  await sso.getByRole("button", { name: "Sign In" }).click();
  await expect(sso.getByRole("navigation", { name: "Main" }).getByRole("link", { name: user })).toBeVisible();

  const account = (await (await api(request, "GET", `/api/v1/users/${user}`)).json()) as {
    source: string;
    externalId?: string;
    scim?: { provider: string; userName: string };
  };
  expect(account.source).toBe(`saml:${provider}`);
  // Bound to the sign-in's subject: Keycloak's persistent NameID.
  expect(account.externalId).toMatch(/^G-/);
  expect(account.scim).toMatchObject({ provider, userName: "ScimUser" });
  const users = (await (await api(request, "GET", "/api/v1/users")).json()) as {
    users: { username: string }[];
  };
  expect(users.users.filter((u) => u.username.startsWith(user))).toHaveLength(1);
  const same = await scimCall(
    request,
    secret,
    "GET",
    `/Users?filter=${encodeURIComponent('userName eq "scimuser"')}`,
  );
  expect(((await same.json()) as { Resources: { id: string }[] }).Resources.map((r) => r.id)).toEqual([id]);

  // Deactivation ends the session at once.
  const off = await scimCall(request, secret, "PATCH", `/Users/${id}`, {
    schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    Operations: [{ op: "Replace", path: "active", value: "False" }],
  });
  expect(off.status(), await off.text()).toBe(200);
  expect((await sso.request.get("/api/v1/auth/me")).status()).toBe(401);
  await context.close();

  // SCIM's deactivation while an admin has the user disabled waits: the user page explains it, and the admin's
  // enable applies it instead, with a warning.
  const active = (value: string) =>
    scimCall(request, secret, "PATCH", `/Users/${id}`, {
      schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
      Operations: [{ op: "Replace", path: "active", value }],
    });
  expect((await active("True")).status()).toBe(200);
  await api(request, "PATCH", `/api/v1/users/${user}`, { disabled: true });
  expect((await active("False")).status()).toBe(200);
  await page.goto(`/ui/users/${user}`);
  await expect(page.getByText(/deactivated this user \(SCIM active=false\)/)).toBeVisible();
  await expectAccessible(page);
  await page.getByLabel(/^Disabled/).uncheck();
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText(/so they stay disabled, now by the identity provider/)).toBeVisible();
  await expect(page.getByLabel(/^Disabled/)).toBeChecked();
  const after = (await (await api(request, "GET", `/api/v1/users/${user}`)).json()) as {
    disabled: boolean;
    scim?: { disabledAt?: string; inactiveRequestedAt?: string };
  };
  expect(after.disabled).toBe(true);
  expect(after.scim?.disabledAt).toBeTruthy();
  expect(after.scim?.inactiveRequestedAt).toBeUndefined();

  // Clean up: SCIM deletes the user (kept, restorable by the next run), and the admin deletes the token in the
  // portal, after which it stops working.
  expect((await scimCall(request, secret, "DELETE", `/Users/${id}`)).status()).toBe(204);
  const tokens = (await (await api(request, "GET", "/api/v1/scim/tokens")).json()) as {
    tokens: { id: number; hint: string }[];
  };
  const mine = tokens.tokens.filter((t) => secret.startsWith(t.hint.replace(/…$/, "")));
  expect(mine).toHaveLength(1);
  page.on("dialog", (d) => void d.accept());
  await page.goto("/ui/scim");
  const row = page.getByRole("row").filter({ hasText: mine[0]?.hint ?? "" });
  await row.getByRole("button", { name: "Delete e2e" }).click();
  await expect.poll(async () => (await scimCall(request, secret, "GET", "/Users")).status()).toBe(401);
});
