// SPDX-License-Identifier: Apache-2.0
// The main navigation, grouped by what people come to do: artifacts, security, administration (admins only), and
// their own API keys and account at the bottom. On wide screens it can collapse to an icon rail (remembered in this
// browser); on phones it is a modal drawer (a native <dialog>) opened from the top bar.

import { useEffect, useRef, useState, type RefObject } from "react";
import { api } from "../api";
import { useSession } from "../auth";
import { useAsync } from "../hooks";
import { Icon, LogoMark, type IconName } from "../icons/Icon";
import { Link } from "../router";
import type { SystemInfo } from "../types";

type Item = [to: string, text: string, icon: IconName];
type Group = { title: string; items: Item[]; admin?: boolean };

export const navGroups: Group[] = [
  {
    title: "Artifacts",
    items: [
      ["/", "Home", "house"],
      ["/repositories", "Repositories", "boxes"],
      ["/search", "Search", "search"],
    ],
  },
  {
    title: "Security",
    items: [
      ["/security", "Overview", "shield-check"],
      ["/security/blocked", "Blocked", "shield-exclamation-point"],
      ["/security/requests", "Requests", "scroll-text"],
      ["/security/exceptions", "Exceptions", "list-checks"],
    ],
  },
  {
    title: "Administration",
    admin: true,
    items: [
      ["/users", "Users", "user"],
      ["/groups", "Groups", "users"],
      ["/permissions", "Permissions", "lock"],
      ["/ci-trust", "CI trust", "bot"],
      ["/scim", "SCIM", "key-round"],
      ["/system", "System", "server"],
    ],
  },
];

/** Admin-only entries outside the Administration group. */
const adminOnly = new Set(["/security/blocked"]);

/** The nav entry for a path: the longest entry that is the path or a parent of it. */
export function activeEntry(path: string, entries: string[]): string | undefined {
  return entries
    .filter((to) => (to === "/" ? path === "/" : path === to || path.startsWith(to + "/")))
    .sort((a, b) => b.length - a.length)[0];
}

const railKey = "stashyard.sidebar";

/** Whether the sidebar is collapsed to the icon rail, remembered in this browser. */
export function useRail(): [boolean, () => void] {
  const [rail, setRail] = useState(() => {
    try {
      return localStorage.getItem(railKey) === "rail";
    } catch {
      return false;
    }
  });
  const toggle = () => {
    const next = !rail;
    setRail(next);
    try {
      if (next) localStorage.setItem(railKey, "rail");
      else localStorage.removeItem(railKey);
    } catch {
      // Remembered for this page only.
    }
  };
  return [rail, toggle];
}

/** The brand, the grouped navigation and the node it is served from; shared by the sidebar and the drawer. */
function NavContent({ idPrefix, path, rail = false }: { idPrefix: string; path: string; rail?: boolean }) {
  const { me } = useSession();
  const info = useAsync(() => api.get<SystemInfo>("/system/info"), []);
  const groups = navGroups
    .filter((g) => !g.admin || me.admin)
    .map((g) => ({ ...g, items: g.items.filter(([to]) => me.admin || !adminOnly.has(to)) }));
  const active = activeEntry(path, [
    ...groups.flatMap((g) => g.items.map(([to]) => to)),
    "/tokens",
    "/account",
  ]);
  const link = ([to, text, icon]: Item) => (
    <li key={to}>
      <Link to={to} aria-current={active === to ? "page" : undefined} title={rail ? text : undefined}>
        <Icon name={icon} size={20} />
        <span className="nav-text">{text}</span>
      </Link>
    </li>
  );
  return (
    <>
      <Link to="/" className="brand">
        <LogoMark />
        <span className="nav-text">Stashyard</span>
      </Link>
      <nav aria-label="Main">
        {groups.map((g) => (
          <div className="nav-group" key={g.title}>
            <p className="nav-heading" id={`${idPrefix}-${g.title}`}>
              {g.title}
            </p>
            <ul aria-labelledby={`${idPrefix}-${g.title}`}>{g.items.map(link)}</ul>
          </div>
        ))}
        <ul className="nav-foot">
          {link(["/tokens", "API keys", "key-round"])}
          {link(["/account", me.username, "user"])}
        </ul>
      </nav>
      {info.data && (
        <p className="node-info nav-text" title={`Commit ${info.data.commit}`}>
          {info.data.node} · {info.data.version}
        </p>
      )}
    </>
  );
}

/** The sidebar on wide screens; hidden on phones, where NavDrawer takes its place. */
export function Sidebar({
  path,
  rail,
  onToggleRail,
}: {
  path: string;
  rail: boolean;
  onToggleRail: () => void;
}) {
  const label = rail ? "Expand sidebar" : "Collapse sidebar";
  return (
    <aside className="sidebar">
      <NavContent idPrefix="sidebar" path={path} rail={rail} />
      <button
        type="button"
        className="rail-toggle ghost"
        title={rail ? label : undefined}
        onClick={onToggleRail}
      >
        <Icon name="panel-left" size={20} />
        <span className="nav-text">{label}</span>
      </button>
    </aside>
  );
}

/**
 * The phone navigation: a modal <dialog>, so focus stays inside and the page behind is inert. Escape, the close
 * button, a click on the backdrop or following a link closes it; onClose then returns focus to the Menu button.
 */
export function NavDrawer({
  id,
  path,
  open,
  onClose,
  returnFocus,
}: {
  id: string;
  path: string;
  open: boolean;
  onClose: () => void;
  returnFocus: RefObject<HTMLButtonElement | null>;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  // Still open when the dialog closes: the person closed it, so focus goes back to the Menu button. Otherwise a
  // navigation closed it and the new page takes focus.
  const openRef = useRef(open);
  useEffect(() => {
    openRef.current = open;
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal?.();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    // A click on the dialog itself (not its contents) is a click on the backdrop. Keyboard users have Escape and
    // the close button.
    // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions
    <dialog
      id={id}
      ref={ref}
      className="drawer"
      aria-label="Navigation"
      onClose={() => {
        const byPerson = openRef.current;
        onClose();
        if (byPerson) returnFocus.current?.focus();
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) ref.current?.close();
      }}
    >
      {open && (
        <div className="drawer-body">
          <button type="button" className="icon-button drawer-close" onClick={() => ref.current?.close()}>
            <Icon name="x" size={20} />
            <span className="visually-hidden">Close navigation</span>
          </button>
          <NavContent idPrefix={id} path={path} />
        </div>
      )}
    </dialog>
  );
}
