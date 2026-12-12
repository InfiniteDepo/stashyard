// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { api, ApiError, setUnauthenticatedHandler } from "./api";
import { SessionContext, useSession, type Session } from "./auth";
import { Loading, Notice } from "./components";
import { ExpiryBanner } from "./ExpiryBanner";
import { Link, match, navigate, useLocation } from "./router";
import { applyTheme, savedTheme, type Theme } from "./theme";
import type { Me } from "./types";
import { Login } from "./pages/Login";
import { Home } from "./pages/Home";
import { Search } from "./pages/Search";
import { Repositories } from "./pages/Repositories";
import { RepositoryForm } from "./pages/RepositoryForm";
import { RepositoryPage } from "./pages/Repository";
import { ArtifactPage } from "./pages/Artifact";
import { Users, UserPage } from "./pages/Users";
import { Groups, GroupPage } from "./pages/Groups";
import { Permissions, PermissionPage } from "./pages/Permissions";
import { Tokens } from "./pages/Tokens";
import { Security } from "./pages/Security";
import { System } from "./pages/System";
import { Account } from "./pages/Account";

type Route = [pattern: string, render: (params: Record<string, string>) => ReactNode, admin?: boolean];

const routes: Route[] = [
  ["/", () => <Home />],
  ["/search", () => <Search />],
  ["/repositories", () => <Repositories />],
  ["/repositories/new", () => <RepositoryForm />, true],
  ["/repositories/:name", (p) => <RepositoryPage name={p.name as string} tab="browse" />],
  ["/repositories/:name/artifact", (p) => <ArtifactPage name={p.name as string} />],
  ["/repositories/:name/:tab", (p) => <RepositoryPage name={p.name as string} tab={p.tab as string} />],
  ["/users", () => <Users />, true],
  ["/users/:name", (p) => <UserPage name={p.name as string} />, true],
  ["/groups", () => <Groups />, true],
  ["/groups/:name", (p) => <GroupPage name={p.name as string} />, true],
  ["/permissions", () => <Permissions />, true],
  ["/permissions/:name", (p) => <PermissionPage name={p.name as string} />, true],
  ["/tokens", () => <Tokens />],
  ["/security", () => <Security tab="overview" />],
  ["/security/:tab", (p) => <Security tab={p.tab as string} />],
  ["/system", () => <System tab="nodes" />, true],
  ["/system/:tab", (p) => <System tab={p.tab as string} />, true],
  ["/account", () => <Account />],
];

export function App() {
  const [me, setMe] = useState<Me | null>();
  const [error, setError] = useState<string>();
  const load = useCallback(() => {
    api.get<Me>("/auth/me").then(
      (m) => {
        setMe(m);
        setError(undefined);
      },
      (e: unknown) => {
        if (e instanceof ApiError && e.status === 401) setMe(null);
        else setError(e instanceof Error ? e.message : String(e));
      },
    );
  }, []);
  useEffect(() => {
    load();
    setUnauthenticatedHandler(() => setMe(null));
  }, [load]);

  if (error) {
    return (
      <main className="centered">
        <Notice kind="error">Cannot reach the server: {error}</Notice>
      </main>
    );
  }
  if (me === undefined) return <Loading />;
  if (me === null) return <Login onSignedIn={load} />;
  const session: Session = {
    me,
    refresh: load,
    signOut: async () => {
      await api.post("/auth/logout").catch(() => undefined);
      setMe(null);
      navigate("/", { replace: true });
    },
  };
  return (
    <SessionContext.Provider value={session}>
      <Layout />
    </SessionContext.Provider>
  );
}

function Layout() {
  const { me, signOut } = useSession();
  const loc = useLocation();
  const mainRef = useRef<HTMLElement>(null);
  // The mobile menu is open for the page it was opened on, so navigating closes it.
  const [menuFor, setMenuFor] = useState<string | null>(null);
  const menuOpen = menuFor === loc.path;
  const [theme, setTheme] = useState<Theme>(savedTheme());

  // Move focus to the page on navigation, so screen readers announce the new page.
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    mainRef.current?.focus();
  }, [loc.path]);

  let page: ReactNode = <NotFound />;
  for (const [pattern, render, adminOnly] of routes) {
    const params = match(pattern, loc.path);
    if (params) {
      page = adminOnly && !me.admin ? <Forbidden /> : render(params);
      break;
    }
  }
  const section = "/" + (loc.path.split("/")[1] ?? "");
  const nav: [string, string, boolean?][] = [
    ["/repositories", "Repositories"],
    ["/search", "Search"],
    ["/security", "Security"],
    ["/users", "Users", true],
    ["/groups", "Groups", true],
    ["/permissions", "Permissions", true],
    ["/system", "System", true],
    ["/tokens", "API keys"],
  ];
  const cycle: Record<Theme, Theme> = { system: "light", light: "dark", dark: "system" };
  return (
    <>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header className="top">
        <Link to="/" className="brand">
          Stashyard
        </Link>
        <button
          type="button"
          className="menu-toggle"
          aria-expanded={menuOpen}
          aria-controls="main-nav"
          onClick={() => setMenuFor(menuOpen ? null : loc.path)}
        >
          Menu
        </button>
        <nav id="main-nav" aria-label="Main" className={menuOpen ? "open" : undefined}>
          <ul>
            {nav
              .filter(([, , adminOnly]) => !adminOnly || me.admin)
              .map(([to, text]) => (
                <li key={to}>
                  <Link to={to} aria-current={section === to ? "page" : undefined}>
                    {text}
                  </Link>
                </li>
              ))}
          </ul>
          <div className="user">
            <button
              type="button"
              className="link"
              onClick={() => {
                const next = cycle[theme];
                applyTheme(next);
                setTheme(next);
              }}
            >
              Theme: {theme}
            </button>
            <Link to="/account">{me.username}</Link>
            <button type="button" className="link" onClick={() => void signOut()}>
              Sign out
            </button>
          </div>
        </nav>
      </header>
      <main id="main" ref={mainRef} tabIndex={-1}>
        <ExpiryBanner tokens={me.expiringTokens} />
        {page}
      </main>
    </>
  );
}

function NotFound() {
  return (
    <>
      <h1>Not found</h1>
      <p>
        There is no page here. Go to the <Link to="/repositories">repositories</Link>.
      </p>
    </>
  );
}

function Forbidden() {
  return (
    <>
      <h1>Admins only</h1>
      <p>This page needs administrator rights.</p>
    </>
  );
}
