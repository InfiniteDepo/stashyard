// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, render, renderHook, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api";
import { SessionContext } from "../auth";
import type { Me, SystemInfo } from "../types";
import { Menu } from "./Menu";
import { activeEntry, Sidebar, useRail } from "./Sidebar";
import { crumbs } from "./TopBar";

const info: SystemInfo = {
  version: "1.2.3",
  commit: "abc1234",
  node: "node-a",
  schemaVersion: 1,
  formats: [],
};

beforeEach(() => {
  localStorage.clear();
  vi.spyOn(api, "get").mockResolvedValue(info);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderSidebar(admin: boolean, rail = false) {
  const me = { username: "owner", displayName: "Owner", admin, groups: [] } as unknown as Me;
  return render(
    <SessionContext.Provider value={{ me, refresh: () => {}, signOut: async () => {} }}>
      <Sidebar path="/security/requests" rail={rail} onToggleRail={() => {}} />
    </SessionContext.Provider>,
  );
}

describe("Sidebar", () => {
  it("shows the Administration group and the blocked log only to admins", async () => {
    renderSidebar(true);
    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(within(nav).getByRole("link", { name: "Users" })).toBeInTheDocument();
    expect(within(nav).getByRole("link", { name: "CI trust" })).toHaveAttribute("href", "/ui/ci-trust");
    expect(within(nav).getByRole("link", { name: "SCIM" })).toHaveAttribute("href", "/ui/scim");
    expect(within(nav).getByRole("link", { name: "Blocked" })).toBeInTheDocument();
    expect(within(nav).getByRole("link", { name: "Requests" })).toHaveAttribute("aria-current", "page");
    expect(await screen.findByText("node-a · 1.2.3")).toHaveAttribute("title", "Commit abc1234");
  });

  it("leaves admin entries out for everyone else", async () => {
    renderSidebar(false);
    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(within(nav).queryByText("Administration")).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: "Users" })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: "Blocked" })).not.toBeInTheDocument();
    expect(within(nav).getByRole("link", { name: "Requests" })).toHaveAttribute("aria-current", "page");
    await screen.findByText("node-a · 1.2.3");
  });

  it("names the rail toggle for what it does", async () => {
    renderSidebar(false, true);
    expect(screen.getByRole("button", { name: "Expand sidebar" })).toBeInTheDocument();
    cleanup();
    renderSidebar(false, false);
    expect(screen.getByRole("button", { name: "Collapse sidebar" })).toBeInTheDocument();
    await screen.findByText("node-a · 1.2.3");
  });
});

describe("useRail", () => {
  it("remembers the rail in this browser", () => {
    const first = renderHook(() => useRail());
    expect(first.result.current[0]).toBe(false);
    act(() => first.result.current[1]());
    expect(first.result.current[0]).toBe(true);
    expect(localStorage.getItem("stashyard.sidebar")).toBe("rail");
    expect(renderHook(() => useRail()).result.current[0]).toBe(true);
    act(() => first.result.current[1]());
    expect(localStorage.getItem("stashyard.sidebar")).toBeNull();
    expect(renderHook(() => useRail()).result.current[0]).toBe(false);
  });
});

describe("activeEntry", () => {
  const entries = ["/", "/repositories", "/security", "/security/exceptions", "/tokens"];
  it("picks the longest entry that is the path or a parent of it", () => {
    expect(activeEntry("/", entries)).toBe("/");
    expect(activeEntry("/repositories/libs/settings", entries)).toBe("/repositories");
    expect(activeEntry("/security/requests", entries)).toBe("/security");
    expect(activeEntry("/security/exceptions", entries)).toBe("/security/exceptions");
    expect(activeEntry("/repositoriesx", entries)).toBeUndefined();
  });
});

describe("crumbs", () => {
  it("names the section, the item and the tab", () => {
    expect(crumbs("/")).toEqual([["Home", undefined]]);
    expect(crumbs("/repositories")).toEqual([["Repositories", undefined]]);
    expect(crumbs("/ci-trust")).toEqual([["CI trust", undefined]]);
    expect(crumbs("/scim")).toEqual([["SCIM", undefined]]);
    expect(crumbs("/repositories/my%20libs/settings")).toEqual([
      ["Repositories", "/repositories"],
      ["my libs", "/repositories/my%20libs"],
      ["Settings", undefined],
    ]);
    expect(crumbs("/security/blocked")).toEqual([
      ["Security", "/security"],
      ["Blocked", undefined],
    ]);
  });
});

describe("Menu", () => {
  it("opens, moves with the arrow keys, and closes with Escape back on its button", async () => {
    const user = userEvent.setup();
    render(
      <Menu label="Things" button="T">
        <button type="button" role="menuitem" tabIndex={-1}>
          One
        </button>
        <button type="button" role="menuitem" tabIndex={-1}>
          Two
        </button>
      </Menu>,
    );
    const button = screen.getByRole("button", { name: "Things" });
    expect(button).toHaveAttribute("aria-expanded", "false");
    await user.click(button);
    expect(screen.getByRole("menu", { name: "Things" })).toBeInTheDocument();
    expect(screen.getByRole("menuitem", { name: "One" })).toHaveFocus();
    await user.keyboard("{ArrowDown}");
    expect(screen.getByRole("menuitem", { name: "Two" })).toHaveFocus();
    await user.keyboard("{ArrowDown}");
    expect(screen.getByRole("menuitem", { name: "One" })).toHaveFocus();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
    expect(button).toHaveFocus();
  });

  it("closes when an item is chosen", async () => {
    const user = userEvent.setup();
    render(
      <Menu label="Things" button="T">
        <button type="button" role="menuitem" tabIndex={-1}>
          One
        </button>
      </Menu>,
    );
    await user.click(screen.getByRole("button", { name: "Things" }));
    await user.click(screen.getByRole("menuitem", { name: "One" }));
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
  });
});
