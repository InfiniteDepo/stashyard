// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { api, ApiError, setUnauthenticatedHandler } from "./api";
import { SessionContext, useSession, type Session } from "./auth";
import { Loading, Notice } from "./components";
import { ExpiryBanner } from "./ExpiryBanner";
import { NavDrawer, Sidebar, useRail } from "./shell/Sidebar";
import { TopBar } from "./shell/TopBar";
import { Link, match, navigate, safeNext, useLocation } from "./router";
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
import { CITrust } from "./pages/CITrust";
import { SCIM } from "./pages/SCIM";
import { Security } from "./pages/Security";
import { System } from "./pages/System";
import { Account } from "./pages/Account";

type Route = [pattern: string, render: (params: Record<string, string>) => ReactNode, admin?: boolean];

const routes: Route[] = [
  ["/", () => <Home />],
  // Signed out, every path shows sign-in; signed in, Layout sends /login on to where the person was going.
  ["/login", () => <Loading />],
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
  ["/ci-trust", () => <CITrust />, true],
  ["/scim", () => <SCIM />, true],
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
  const { me } = useSession();
  const loc = useLocation();
  const mainRef = useRef<HTMLElement>(null);
  // The phone drawer is open for the page it was opened on, so navigating closes it.
  const [menuFor, setMenuFor] = useState<string | null>(null);
  const menuOpen = menuFor === loc.path;
  const [rail, toggleRail] = useRail();
  const menuButton = useRef<HTMLButtonElement>(null);

  // /login once signed in (just now, or already): on to ?next= if it is a safe portal path, else home. Here and
  // not in the route's page, so the navigation comes after this component listens for it (a child's effects run
  // before its parent's).
  const signedInNext = loc.path === "/login" ? safeNext(loc.query.get("next")) : undefined;
  useEffect(() => {
    if (signedInNext !== undefined) navigate(signedInNext, { replace: true });
  }, [signedInNext]);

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
  return (
    <>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <div className={"app" + (rail ? " rail" : "")}>
        <Sidebar path={loc.path} rail={rail} onToggleRail={toggleRail} />
        <div className="frame">
          <TopBar
            path={loc.path}
            navId="main-nav"
            menuOpen={menuOpen}
            menuButton={menuButton}
            onMenu={() => setMenuFor(menuOpen ? null : loc.path)}
          />
          <main id="main" ref={mainRef} tabIndex={-1}>
            <ExpiryBanner tokens={me.expiringTokens} />
            {page}
          </main>
        </div>
      </div>
      <NavDrawer
        id="main-nav"
        path={loc.path}
        open={menuOpen}
        onClose={() => setMenuFor(null)}
        returnFocus={menuButton}
      />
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
