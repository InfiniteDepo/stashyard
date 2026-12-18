// SPDX-License-Identifier: Apache-2.0
// The top bar: the menu button (phones), where you are, a search field ("/" focuses it), the theme menu and the
// user menu.

import { useEffect, useRef, useState, type RefObject } from "react";
import { useSession } from "../auth";
import { Form } from "../form";
import { Icon, type IconName } from "../icons/Icon";
import { Link, navigate } from "../router";
import { useTheme, type Theme } from "../theme";
import { Menu } from "./Menu";

const sections: Record<string, string> = {
  repositories: "Repositories",
  search: "Search",
  security: "Security",
  users: "Users",
  groups: "Groups",
  permissions: "Permissions",
  "ci-trust": "CI trust",
  scim: "SCIM",
  system: "System",
  tokens: "API keys",
  account: "Account",
};

const tabSections = new Set(["security", "system"]);

function title(segment: string): string {
  const s = segment.replace(/-/g, " ");
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function decode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

/** The trail for a portal path: [text, link or undefined for the current page]. */
export function crumbs(path: string): [string, string | undefined][] {
  const parts = path.split("/").filter(Boolean);
  const first = parts[0];
  if (!first) return [["Home", undefined]];
  const out: [string, string | undefined][] = [];
  let to = "";
  parts.forEach((p, i) => {
    to += "/" + p;
    // The second part names an item (a repository, a user), except in sections whose second part is a tab.
    const isItem = i === 1 && !tabSections.has(first);
    const text = i === 0 ? (sections[p] ?? title(p)) : isItem ? decode(p) : title(decode(p));
    out.push([text, i === parts.length - 1 ? undefined : to]);
  });
  return out;
}

function Breadcrumbs({ path }: { path: string }) {
  return (
    <nav aria-label="Breadcrumb" className="crumbs">
      <ol>
        {crumbs(path).map(([text, to], i) => (
          <li key={i}>{to ? <Link to={to}>{text}</Link> : <span aria-current="page">{text}</span>}</li>
        ))}
      </ol>
    </nav>
  );
}

function isEditable(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  return el.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName);
}

function SearchField() {
  const input = useRef<HTMLInputElement>(null);
  const [q, setQ] = useState("");
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || isEditable(e.target)) return;
      e.preventDefault();
      input.current?.focus();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);
  // An empty search does nothing: there is nothing to report, and the box keeps focus.
  const submit = () => {
    const term = q.trim();
    if (!term) return;
    navigate("/search?q=" + encodeURIComponent(term));
    setQ("");
    input.current?.blur();
  };
  return (
    <Form role="search" aria-label="Global" className="top-search" onSubmit={submit} summary={false}>
      <label htmlFor="top-search" className="visually-hidden">
        Search artifacts
      </label>
      <Icon name="search" />
      <input
        id="top-search"
        ref={input}
        type="search"
        value={q}
        onChange={(e) => setQ(e.target.value)}
        placeholder="Search artifacts"
        aria-keyshortcuts="/"
        autoComplete="off"
      />
      <kbd aria-hidden="true">/</kbd>
    </Form>
  );
}

const themeIcons: Record<Theme, IconName> = { system: "monitor", light: "sun", dark: "moon" };
const themeNames: Record<Theme, string> = { system: "System", light: "Light", dark: "Dark" };

/** The three theme choices as menu radio items; used by the theme menu and the user menu. */
function ThemeItems() {
  const { theme, setTheme } = useTheme();
  return (
    <>
      {(["system", "light", "dark"] as const).map((t) => (
        <button
          key={t}
          type="button"
          role="menuitemradio"
          aria-checked={theme === t}
          tabIndex={-1}
          onClick={() => setTheme(t)}
        >
          <Icon name={themeIcons[t]} />
          <span>{themeNames[t]}</span>
          {theme === t && <Icon name="check" className="menu-check" />}
        </button>
      ))}
    </>
  );
}

function ThemeMenu() {
  const { theme } = useTheme();
  return (
    <Menu
      label={`Theme: ${themeNames[theme]}`}
      button={<Icon name={themeIcons[theme]} size={18} />}
      buttonClassName="icon-button"
    >
      <ThemeItems />
    </Menu>
  );
}

function initials(name: string): string {
  const words = name.split(/[\s._@-]+/).filter(Boolean);
  const letters = words.length > 1 ? (words[0]?.[0] ?? "") + (words[1]?.[0] ?? "") : name.slice(0, 2);
  return letters.toUpperCase();
}

function UserMenu() {
  const { me, signOut } = useSession();
  const name = me.displayName || me.username;
  return (
    <Menu
      label="Account menu"
      button={<span className="avatar">{initials(name)}</span>}
      buttonClassName="avatar-button"
    >
      <>
        <Link to="/account" role="menuitem" tabIndex={-1} className="menu-account">
          <Icon name="user" />
          <span>
            Account
            <small className="muted">{name}</small>
          </span>
        </Link>
        <Link to="/tokens" role="menuitem" tabIndex={-1}>
          <Icon name="key-round" />
          <span>API keys</span>
        </Link>
        <div role="group" aria-labelledby="user-menu-theme" className="menu-group">
          <div id="user-menu-theme" className="menu-heading" aria-hidden="true">
            Theme
          </div>
          <ThemeItems />
        </div>
        <button type="button" role="menuitem" tabIndex={-1} onClick={() => void signOut()}>
          <Icon name="log-out" />
          <span>Sign out</span>
        </button>
      </>
    </Menu>
  );
}

export function TopBar({
  path,
  navId,
  menuOpen,
  menuButton,
  onMenu,
}: {
  path: string;
  navId: string;
  menuOpen: boolean;
  /** The Menu button, so the drawer can return focus to it when it closes. */
  menuButton: RefObject<HTMLButtonElement | null>;
  onMenu: () => void;
}) {
  return (
    <header className="topbar">
      <button
        type="button"
        ref={menuButton}
        className="menu-toggle icon-button"
        aria-expanded={menuOpen}
        aria-controls={navId}
        onClick={onMenu}
      >
        <Icon name={menuOpen ? "x" : "menu"} size={20} />
        <span className="visually-hidden">Menu</span>
      </button>
      <Breadcrumbs path={path} />
      <div className="topbar-end">
        <SearchField />
        <ThemeMenu />
        <UserMenu />
      </div>
    </header>
  );
}
