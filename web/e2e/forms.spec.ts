// SPDX-License-Identifier: Apache-2.0
// Forms report every problem where the person is looking, on a phone as on a desktop (web/src/form.tsx,
// CONTRIBUTING.md "Portal forms"): a field's error under it and in a summary, focus on the field, and nothing sent;
// a failed request next to its field or its submit button. And the navigation is never cut off.

import { devices, expect, test, type Page } from "@playwright/test";
import { expectAccessible, run, signIn } from "./helpers";

// A phone of the Pixel class; test.use cannot set the browser inside a file, and it is Chromium anyway.
// eslint-disable-next-line @typescript-eslint/no-unused-vars
const { defaultBrowserType, ...pixel } = devices["Pixel 7"];

/** Counts the portal's requests that create a repository. */
function creates(page: Page): string[] {
  const sent: string[] = [];
  page.on("request", (r) => {
    if (r.method() === "POST" && new URL(r.url()).pathname === "/api/v1/repositories") sent.push(r.url());
  });
  return sent;
}

/** The remote form for a pypi repository, filled in except for its upstream URL. */
async function remoteForm(page: Page, name: string) {
  await page.goto("/ui/repositories/new");
  await page.getByLabel("Name", { exact: true }).fill(name);
  await page.getByLabel("Format").selectOption("pypi");
  await page.getByLabel("Kind").selectOption("remote");
}

/** That el is inside the visible part of the page (the person sees it without scrolling). */
async function inView(page: Page, selector: ReturnType<Page["locator"]>) {
  const box = await selector.boundingBox();
  const size = page.viewportSize();
  expect(box && size).toBeTruthy();
  if (!box || !size) return;
  expect(box.y).toBeGreaterThanOrEqual(0);
  expect(box.y + box.height).toBeLessThanOrEqual(size.height);
}

for (const [where, use] of [
  ["desktop", {}],
  ["phone", pixel],
] as const) {
  test.describe(`forms on a ${where}`, () => {
    test.use(use);

    test("a remote repository without an upstream URL shows why and sends nothing", async ({ page }) => {
      const sent = creates(page);
      await signIn(page);
      await remoteForm(page, `pypi-${where}-${run}`);
      await page.getByRole("button", { name: "Create repository" }).click();

      const url = page.getByLabel("Upstream URL");
      const message = "Upstream URL is required for a remote repository.";
      await expect(url).toBeFocused();
      await expect(url).toHaveAttribute("aria-invalid", "true");
      await inView(page, url);
      // Under the field, linked to it, and in the summary at the top, as a link to the field.
      await expect(page.locator(".field-invalid").getByText(message)).toBeVisible();
      await expect(url).toHaveAccessibleDescription(new RegExp(message.replace(/\./g, "\\.")));
      const summary = page.getByRole("alert").filter({ hasText: "There is a problem" });
      await expect(summary.getByRole("link", { name: message })).toBeVisible();
      expect(sent).toEqual([]);
      await expectAccessible(page);

      // Fixing the field clears its error; then the repository is created.
      await url.fill("https://pypi.org/simple/");
      await expect(url).not.toHaveAttribute("aria-invalid");
      await expect(summary).toBeHidden();
      await page.getByRole("button", { name: "Create repository" }).click();
      await expect(page).toHaveURL(new RegExp(`/ui/repositories/pypi-${where}-${run}$`));
      expect(sent).toHaveLength(1);
    });

    test("a server error shows on the field it names, or next to the submit button", async ({ page }) => {
      await signIn(page);
      await page.route("**/api/v1/repositories", (route) =>
        route.request().method() === "POST"
          ? route.fulfill({
              status: 400,
              contentType: "application/json",
              body: JSON.stringify({
                error: "invalid repository: remote.url must be an absolute http or https URL",
                field: "remote.url",
              }),
            })
          : route.fallback(),
      );
      await remoteForm(page, `mock-${where}-${run}`);
      const url = page.getByLabel("Upstream URL");
      await url.fill("https://upstream.example.org/simple/");
      await page.getByRole("button", { name: "Create repository" }).click();
      await expect(url).toHaveAttribute("aria-invalid", "true");
      await expect(url).toBeFocused();
      await expect(page.locator(".field-invalid").getByText(/remote\.url must be an absolute/)).toBeVisible();
      await expect(page.getByRole("button", { name: "Create repository" })).toBeEnabled();

      // An error about no field: in the summary and next to the button, in view.
      await page.unroute("**/api/v1/repositories");
      await page.route("**/api/v1/repositories", (route) =>
        route.request().method() === "POST"
          ? route.fulfill({
              status: 403,
              contentType: "application/json",
              body: JSON.stringify({ error: "permission denied: only administrators create repositories" }),
            })
          : route.fallback(),
      );
      await url.fill("https://upstream.example.org/pypi/");
      await page.getByRole("button", { name: "Create repository" }).click();
      const near = page.locator(".submit-error");
      await expect(near).toHaveText("permission denied: only administrators create repositories");
      await inView(page, near);
      await expect(page.getByRole("alert")).toContainText("permission denied");
    });
  });
}

// The navigation fits on a phone, in a narrow window and on a desktop, with larger text too: no heading or link
// is cut off at either edge, and nothing scrolls sideways.
for (const [where, use] of [
  ["phone", pixel],
  ["narrow window", { viewport: { width: 800, height: 900 } }],
  ["desktop", { viewport: { width: 1280, height: 900 } }],
] as const) {
  test(`the navigation is not clipped on a ${where}`, async ({ browser, baseURL }) => {
    const context = await browser.newContext({ ...use, baseURL });
    const page = await context.newPage();
    await signIn(page);
    for (const textSize of ["100%", "150%"]) {
      await page.evaluate((s) => (document.documentElement.style.fontSize = s), textSize);
      const menu = page.getByRole("button", { name: "Menu", exact: true });
      // On a phone, the drawer the Menu button opens; otherwise the sidebar.
      const drawer = await menu.isVisible();
      if (drawer) await menu.click();
      const nav = page.locator(drawer ? "dialog.drawer[open]" : ".sidebar");
      await expect(nav.locator(".nav-heading").first()).toBeVisible();
      const problems = await nav.evaluate((root) => {
        const out: string[] = [];
        const frame = root.getBoundingClientRect();
        if (root.scrollWidth > root.clientWidth + 1)
          out.push(`navigation scrolls sideways: ${root.scrollWidth}`);
        for (const el of root.querySelectorAll<HTMLElement>(".nav-heading, nav a")) {
          const r = el.getBoundingClientRect();
          if (r.left < frame.left - 1 || r.right > frame.right + 1 || r.left < 0 || r.right > innerWidth + 1)
            out.push(`${el.textContent?.trim()}: ${Math.round(r.left)}-${Math.round(r.right)}`);
          if (el.scrollWidth > el.clientWidth + 1) out.push(`${el.textContent?.trim()} overflows`);
        }
        if (document.documentElement.scrollWidth > innerWidth + 1) out.push("the page scrolls sideways");
        return out;
      });
      expect(problems, `text at ${textSize}`).toEqual([]);
      if (drawer) await page.keyboard.press("Escape");
    }
    await context.close();
  });
}
