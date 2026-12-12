// SPDX-License-Identifier: Apache-2.0
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { Menu } from "./Menu";
import { activeEntry } from "./Sidebar";
import { crumbs } from "./TopBar";

afterEach(cleanup);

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
