// SPDX-License-Identifier: Apache-2.0
// The main navigation, grouped by what people come to do: artifacts, security, administration (admins only), and
// their own API keys and account at the bottom. On wide screens it can collapse to an icon rail (remembered in this
// browser); on phones it is a drawer opened from the top bar.

import { useSession } from "../auth";
import { Icon, LogoMark, type IconName } from "../icons/Icon";
import { Link } from "../router";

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

export function Sidebar({
  id,
  path,
  open,
  rail,
  onToggleRail,
}: {
  id: string;
  path: string;
  open: boolean;
  rail: boolean;
  onToggleRail: () => void;
}) {
  const { me } = useSession();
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
    <aside className={"sidebar" + (open ? " open" : "")} id={id}>
      <Link to="/" className="brand">
        <LogoMark />
        <span className="nav-text">Stashyard</span>
      </Link>
      <nav aria-label="Main">
        {groups.map((g) => (
          <div className="nav-group" key={g.title}>
            <p className="nav-heading" id={`${id}-${g.title}`}>
              {g.title}
            </p>
            <ul aria-labelledby={`${id}-${g.title}`}>{g.items.map(link)}</ul>
          </div>
        ))}
        <ul className="nav-foot">
          {link(["/tokens", "API keys", "key-round"])}
          {link(["/account", me.username, "user"])}
        </ul>
      </nav>
      <button type="button" className="rail-toggle ghost" aria-pressed={rail} onClick={onToggleRail}>
        <Icon name="panel-left" size={20} />
        <span className="nav-text">Collapse sidebar</span>
      </button>
    </aside>
  );
}
