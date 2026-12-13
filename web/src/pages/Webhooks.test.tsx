// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { navigate } from "../router";
import type { Webhook, WebhookDelivery } from "../types";
import {
  deliveryPage,
  generateSecret,
  secretRequired,
  validateWebhook,
  webhookDraft,
  webhookErrorOf,
  webhookInput,
  WebhooksPanel,
} from "./Webhooks";

const hook: Webhook = {
  id: 3,
  repository: "libs",
  url: "https://ci.example.org/hooks/a",
  events: ["artifact.uploaded"],
  enabled: true,
  description: "start the pipeline",
  createdBy: "admin",
  createdAt: "2026-12-13T10:00:00Z",
  updatedAt: "2026-12-13T10:00:00Z",
};

function delivery(id: number, state: WebhookDelivery["state"] = "succeeded"): WebhookDelivery {
  return {
    id,
    deliveryId: `00000000-0000-4000-8000-${String(id).padStart(12, "0")}`,
    event: "artifact.uploaded",
    resource: "artifact:libs/a.txt",
    state,
    attempts: 1,
    responseStatus: state === "succeeded" ? 204 : undefined,
    createdAt: "2026-12-13T10:00:00Z",
    updatedAt: "2026-12-13T10:00:01Z",
  };
}

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(status === 204 ? null : JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

type Handler = (method: string, url: string, body: unknown) => Promise<Response> | undefined;

/** Routes fetch calls to handler, recording them as "METHOD url". */
function serve(handler: Handler) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    const method = init?.method ?? "GET";
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    return handler(method, url, body) ?? json({ error: "not found" }, 404);
  });
  return calls;
}

// jsdom has no modal dialogs: open and close them as browsers do, close firing "close".
const proto = HTMLDialogElement.prototype;
beforeAll(() => {
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
});
afterAll(() => {
  delete (proto as Partial<HTMLDialogElement>).showModal;
  delete (proto as Partial<HTMLDialogElement>).close;
});

beforeEach(() => navigate("/repositories/libs/webhooks", { replace: true }));
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("webhook form logic", () => {
  it("requires a new secret only when the URL changes", () => {
    const d = webhookDraft(hook);
    expect(secretRequired(d, hook)).toBe(false);
    expect(validateWebhook(d, hook)).toEqual({});
    const moved = { ...d, url: "https://ci.example.org/hooks/b" };
    expect(secretRequired(moved, hook)).toBe(true);
    expect(validateWebhook(moved, hook).secret).toMatch(/^Changing the URL needs a new secret/);
    expect(validateWebhook({ ...moved, secret: "x".repeat(16) }, hook)).toEqual({});
    // Surrounding spaces are not a change: the server gets the trimmed URL.
    expect(secretRequired({ ...d, url: ` ${hook.url} ` }, hook)).toBe(false);
    // Creating never requires one: the server generates it.
    expect(secretRequired({ ...webhookDraft(), url: "https://ci.example.org/x" })).toBe(false);
  });

  it("checks the URL, events, description and secret length", () => {
    const d = { ...webhookDraft(), url: "https://ci.example.org/x", events: ["artifact.deleted"] };
    expect(validateWebhook(d)).toEqual({});
    expect(validateWebhook({ ...d, url: "" }).url).toBe("Enter the receiver's URL.");
    expect(validateWebhook({ ...d, url: "ftp://ci.example.org/x" }).url).toMatch(/https URL/);
    expect(validateWebhook({ ...d, url: "not a url" }).url).toMatch(/https URL/);
    expect(validateWebhook({ ...d, events: [] }).events).toMatch(/at least one event/);
    expect(validateWebhook({ ...d, events: [], all: true })).toEqual({});
    expect(validateWebhook({ ...d, secret: "short" }).secret).toBe("The secret must be 16-256 characters.");
    expect(validateWebhook({ ...d, secret: "x".repeat(257) }).secret).toMatch(/16-256/);
    expect(validateWebhook({ ...d, description: "x".repeat(501) }).description).toMatch(/500/);
  });

  it("builds the request body, leaving out an empty secret", () => {
    const d = { ...webhookDraft(hook), url: ` ${hook.url} ` };
    expect(webhookInput(d)).toEqual({
      url: hook.url,
      events: ["artifact.uploaded"],
      enabled: true,
      description: "start the pipeline",
    });
    expect(webhookInput({ ...d, all: true, secret: "s".repeat(20) })).toMatchObject({
      events: ["*"],
      secret: "s".repeat(20),
    });
    expect(webhookDraft({ ...hook, events: ["*"] })).toMatchObject({ all: true, events: [] });
  });

  it("maps the server's 400 messages to their fields", () => {
    expect(webhookErrorOf("bad request: changing the url needs a new secret").secret).toMatch(
      /^Changing the URL needs a new secret/,
    );
    expect(
      webhookErrorOf(
        "bad request: address not allowed for webhooks: 192.0.2.10 is in 192.0.2.0/24 (allow it in webhooks.repositoryAllowedNetworks)",
      ),
    ).toEqual({
      url: "Address not allowed for webhooks: 192.0.2.10 is in 192.0.2.0/24 (allow it in webhooks.repositoryAllowedNetworks).",
    });
    expect(
      webhookErrorOf(
        "bad request: url host must be a DNS name, a dotted-decimal IPv4 address or an IPv6 address",
      ).url,
    ).toMatch(/^URL host must be a DNS name/);
    expect(webhookErrorOf("bad request: url uses http:// for a host outside x; use https").url).toMatch(
      /use https\.$/,
    );
    expect(webhookErrorOf("bad request: secret must be 16-256 characters")).toEqual({
      secret: "Secret must be 16-256 characters.",
    });
    expect(
      webhookErrorOf(
        'bad request: event "user.disabled" belongs to no repository: only global webhooks receive it',
      ).events,
    ).toMatch(/only global webhooks/);
    expect(webhookErrorOf('bad request: unknown event "x" (known: a, or *)').events).toBeDefined();
    expect(
      webhookErrorOf("bad request: description is longer than 500 characters").description,
    ).toBeDefined();
    expect(
      webhookErrorOf(
        "bad request: webhooks need a secrets key to store their signing secret (set STASHYARD_SECRETS_KEY)",
      ),
    ).toEqual({
      form: "Webhooks need a secrets key to store their signing secret (set STASHYARD_SECRETS_KEY)",
    });
  });

  it("counts lengths in UTF-8 bytes, as the server does", () => {
    const d = { ...webhookDraft(), url: "https://ci.example.org/x", all: true };
    // 8 characters, 16 bytes: long enough for the server.
    expect(validateWebhook({ ...d, secret: "é".repeat(8) })).toEqual({});
    expect(validateWebhook({ ...d, secret: "é".repeat(7) }).secret).toMatch(/16-256/);
    expect(validateWebhook({ ...d, description: "é".repeat(251) }).description).toMatch(/500/);
  });

  it("generates 64 hex characters", () => {
    const s = generateSecret();
    expect(s).toMatch(/^[0-9a-f]{64}$/);
    expect(generateSecret()).not.toBe(s);
  });
});

describe("WebhooksPanel", () => {
  it("lists webhooks with their last delivery, and leaves out user events for a repository", async () => {
    const calls = serve((_method, url) => {
      if (url === "/api/v1/repositories/libs/webhooks")
        return json({
          webhooks: [
            { ...hook, lastDelivery: { id: 9, state: "failed", responseStatus: 500, at: hook.updatedAt } },
            { ...hook, id: 4, url: "https://ci.example.org/hooks/quiet" },
          ],
        });
    });
    render(<WebhooksPanel repository="libs" />);
    const row = (await screen.findByText(hook.url)).closest("tr");
    expect(row).not.toBeNull();
    const cells = within(row as HTMLElement);
    expect(cells.getByText("artifact.uploaded")).toBeInTheDocument();
    expect(cells.getByText("active")).toBeInTheDocument();
    expect(cells.getByText("failed")).toBeInTheDocument();
    expect(cells.getByText(/HTTP 500/)).toBeInTheDocument();
    const quiet = screen.getByText("https://ci.example.org/hooks/quiet").closest("tr") as HTMLElement;
    expect(within(quiet).getByText("none yet")).toBeInTheDocument();
    // The list carries each webhook's last delivery: no request per webhook.
    expect(calls.map((c) => c.url)).toEqual(["/api/v1/repositories/libs/webhooks"]);

    await userEvent.click(screen.getByRole("link", { name: "Add webhook" }));
    expect(await screen.findByRole("heading", { name: "Add a webhook" })).toHaveFocus();
    expect(screen.getByRole("checkbox", { name: "artifact.uploaded" })).toBeInTheDocument();
    expect(screen.queryByRole("checkbox", { name: "user.disabled" })).toBeNull();
  });

  it("shows a generated secret once, then drops it and focuses the result", async () => {
    const created = { ...hook, id: 4, url: "https://ci.example.org/hooks/new" };
    let list: Webhook[] = [];
    const calls = serve((method, url) => {
      if (url === "/api/v1/repositories/libs/webhooks" && method === "POST") {
        list = [created];
        return json({ ...created, secret: "f".repeat(64) }, 201);
      }
      if (url === "/api/v1/repositories/libs/webhooks") return json({ webhooks: list });
      if (url.includes("/deliveries")) return json({ deliveries: [] });
    });
    act(() => navigate("/repositories/libs/webhooks?edit=new"));
    render(<WebhooksPanel repository="libs" />);
    await userEvent.type(await screen.findByLabelText("URL"), created.url);
    await userEvent.click(screen.getByRole("checkbox", { name: "artifact.uploaded" }));
    await userEvent.click(screen.getByRole("button", { name: "Create webhook" }));

    const dialog = await screen.findByRole("dialog", { name: "Copy the webhook's secret" });
    expect(dialog).toHaveAccessibleDescription(/You won't see it again/);
    const field = within(dialog).getByLabelText("Signing secret");
    expect(field).toHaveValue("f".repeat(64));
    expect(field).toHaveFocus();
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      url: created.url,
      events: ["artifact.uploaded"],
      enabled: true,
      description: "",
    });

    await userEvent.click(within(dialog).getByRole("button", { name: "Done" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(document.body.textContent).not.toContain("f".repeat(64));
    const result = screen.getByText(`Created the webhook to ${created.url}.`);
    expect(result.closest(".result-box")).toHaveFocus();
  });

  it("requires a secret when the URL changes, and puts the server's errors on their fields", async () => {
    const calls = serve((method, url, body) => {
      if (url === "/api/v1/repositories/libs/webhooks") return json({ webhooks: [hook] });
      if (url === "/api/v1/repositories/libs/webhooks/3" && method === "PUT") {
        const b = body as { url: string; secret?: string };
        if (b.url.includes("192.0.2.10"))
          return json(
            {
              error:
                "bad request: address not allowed for webhooks: 192.0.2.10 is in 192.0.2.0/24 (allow it in webhooks.repositoryAllowedNetworks)",
            },
            400,
          );
        if (!b.secret) return json({ error: "bad request: changing the url needs a new secret" }, 400);
        return json({ ...hook, url: b.url });
      }
      if (url.includes("/deliveries")) return json({ deliveries: [] });
    });
    act(() => navigate("/repositories/libs/webhooks?edit=3"));
    render(<WebhooksPanel repository="libs" />);
    const url = await screen.findByLabelText("URL");
    expect(url).toHaveValue(hook.url);
    expect(screen.getByLabelText("Secret")).not.toBeRequired();

    await userEvent.clear(url);
    await userEvent.type(url, "https://192.0.2.10/hooks");
    const secret = screen.getByLabelText("Secret (required)");
    expect(secret).toBeRequired();
    expect(secret).toHaveAccessibleDescription(/Required, because the URL changed/);

    // The portal stops a URL change without a secret before the server has to.
    await userEvent.click(screen.getByRole("button", { name: "Save webhook" }));
    expect(secret).toHaveAttribute("aria-invalid", "true");
    expect(secret).toHaveAccessibleDescription(/Changing the URL needs a new secret/);
    expect(secret).toHaveFocus();
    expect(calls.filter((c) => c.method === "PUT")).toHaveLength(0);

    await userEvent.click(screen.getByRole("button", { name: "Generate a secret" }));
    expect((secret as HTMLInputElement).value).toMatch(/^[0-9a-f]{64}$/);
    await userEvent.click(screen.getByRole("button", { name: "Save webhook" }));
    await waitFor(() => expect(url).toHaveAttribute("aria-invalid", "true"));
    expect(url).toHaveAccessibleDescription(/Address not allowed for webhooks: 192\.0\.2\.10/);
    expect(url).toHaveFocus();
    expect(secret).not.toHaveAttribute("aria-invalid");

    // A good URL with the new secret saves, and the result reminds that the receiver needs it.
    await userEvent.clear(url);
    await userEvent.type(url, "https://ci.example.org/hooks/b");
    await userEvent.click(screen.getByRole("button", { name: "Save webhook" }));
    expect(
      await screen.findByText(
        /^Saved the webhook to https:\/\/ci\.example\.org\/hooks\/b\. .*make sure the receiver uses it\.$/,
      ),
    ).toBeInTheDocument();
  });

  it("hides the secret as it is typed, and shows it on request or when generated", async () => {
    serve((_method, url) => {
      if (url === "/api/v1/repositories/libs/webhooks") return json({ webhooks: [] });
    });
    act(() => navigate("/repositories/libs/webhooks?edit=new"));
    render(<WebhooksPanel repository="libs" />);
    const secret = await screen.findByLabelText("Secret");
    const toggle = screen.getByRole("button", { name: "Show secret" });
    expect(secret).toHaveAttribute("type", "password");
    expect(toggle).toHaveAttribute("aria-pressed", "false");
    await userEvent.click(toggle);
    expect(secret).toHaveAttribute("type", "text");
    await userEvent.click(toggle);
    expect(secret).toHaveAttribute("type", "password");
    await userEvent.click(screen.getByRole("button", { name: "Generate a secret" }));
    expect(secret).toHaveAttribute("type", "text");
    expect(toggle).toHaveAttribute("aria-pressed", "true");
  });

  it("maps the server's secret-required 400 to the secret field", async () => {
    // Another tab changed the URL meanwhile: the portal kept the old one, the server refuses the update.
    serve((method, url) => {
      if (url === "/api/v1/webhooks") return json({ webhooks: [{ ...hook, repository: undefined }] });
      if (url === "/api/v1/webhooks/3" && method === "PUT")
        return json({ error: "bad request: changing the url needs a new secret" }, 400);
      if (url.includes("/deliveries")) return json({ deliveries: [] });
    });
    act(() => navigate("/system/webhooks?edit=3"));
    render(<WebhooksPanel />);
    expect(await screen.findByRole("checkbox", { name: "user.disabled" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Save webhook" }));
    const secret = screen.getByLabelText("Secret");
    await waitFor(() => expect(secret).toHaveAttribute("aria-invalid", "true"));
    expect(secret).toHaveAccessibleDescription(/Changing the URL needs a new secret/);
  });

  it("deletes after a confirmation and focuses the result", async () => {
    let list = [hook];
    const calls = serve((method, url) => {
      if (url === "/api/v1/repositories/libs/webhooks/3" && method === "DELETE") {
        list = [];
        return json(undefined, 204);
      }
      if (url === "/api/v1/repositories/libs/webhooks") return json({ webhooks: list });
      if (url.includes("/deliveries")) return json({ deliveries: [] });
    });
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    render(<WebhooksPanel repository="libs" />);
    const del = await screen.findByRole("button", { name: `Delete ${hook.url}` });
    await userEvent.click(del);
    expect(calls.filter((c) => c.method === "DELETE")).toHaveLength(0);
    await userEvent.click(del);
    expect(confirm).toHaveBeenCalledTimes(2);
    const result = await screen.findByText(`Deleted the webhook to ${hook.url}.`);
    expect(result.closest(".result-box")).toHaveFocus();
    expect(await screen.findByText("No webhooks yet.")).toBeInTheDocument();
  });

  it("pages the delivery log and redelivers a finished delivery", async () => {
    const page1 = Array.from({ length: deliveryPage }, (_, i) => delivery(200 - i));
    const page2 = [delivery(150, "failed"), delivery(149, "pending")];
    const calls = serve((method, url) => {
      if (url === "/api/v1/repositories/libs/webhooks") return json({ webhooks: [hook] });
      if (url === `/api/v1/repositories/libs/webhooks/3/deliveries?limit=${deliveryPage}`)
        return json({ deliveries: page1 });
      if (url === `/api/v1/repositories/libs/webhooks/3/deliveries?limit=${deliveryPage}&before=151`)
        return json({ deliveries: page2 });
      if (url === "/api/v1/repositories/libs/webhooks/3/deliveries/150/redeliver" && method === "POST")
        return json({ id: 201 }, 202);
    });
    act(() => navigate("/repositories/libs/webhooks?deliveries=3"));
    render(<WebhooksPanel repository="libs" />);
    expect(await screen.findByRole("button", { name: "Redeliver delivery 200" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Newer" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Older" }));
    expect(await screen.findByRole("button", { name: "Redeliver delivery 150" })).toBeInTheDocument();
    // Only finished deliveries can be sent again.
    expect(screen.queryByRole("button", { name: "Redeliver delivery 149" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Older" })).toBeNull();
    expect(screen.getByRole("button", { name: "Newer" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Redeliver delivery 150" }));
    expect(await screen.findByText("Queued delivery 150 again, as delivery 201.")).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/150/redeliver"))).toBe(true);
    // Back to the newest page, where the redelivery is.
    expect(await screen.findByRole("button", { name: "Redeliver delivery 200" })).toBeInTheDocument();
  });
});
