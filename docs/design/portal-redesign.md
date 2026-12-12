<!-- SPDX-License-Identifier: Apache-2.0 -->

# Stashyard portal: UI/UX review and redesign proposal

Reviewer role: senior UI/UX designer. Inputs: the 23 screenshots (light theme, sample data), `web/src` (React 19 + Vite, no UI dependencies), `docs/requirements.md` §8 and `docs/portal.md`, and the CSP in `internal/portal/portal.go`.

---

## 1. Summary

**Overall impression.** The portal is honest, accessible and well-engineered. It has a skip link, labelled fields, `aria-current`, focus management on navigation, AA colours in both themes, axe tests in both schemes and good microcopy ("Empty means no limit", "Previews and manual runs work either way"). It already has a light/dark/system switch.

Visually it reads as a **prototype or document, not a product**:
- No brand mark.
- Text-only navigation.
- Every link is underlined, including the ones inside tables.
- Every badge is the same grey outlined pill.
- Wide, mostly empty pages with 16px body text in data tables.
- Raw JSON and raw error strings.
- `window.confirm` for destructive actions.
- A "Loading…" paragraph instead of skeletons.

The bones are good. Most of the change is a **design-token layer, an app shell, and about 15 shared components**, then a pass over each screen. No UI framework is needed.

**Highest-impact changes, in priority order**

1. **New token system with first-class dark mode.** Use one source of truth with CSS `light-dark()`, an original "signal teal on graphite" identity and a semantic severity scale. It replaces the three duplicated colour blocks in `styles.css`. Also add a no-flash theme bootstrap; today an explicit light/dark choice is applied only after the JS bundle runs.
2. **App shell.** Add a collapsible left sidebar grouped into *Artifacts / Security / Administration*, and a slim top bar with global search (`/` and `Ctrl/⌘ K`), a theme toggle and a user menu. This replaces the 8-item text bar with "Theme: system" and "Sign out" as underlined links.
3. **Data tables that feel like a tool.** Use 14px dense rows, links underlined only on hover inside tables, sortable headers, a sticky header, whole-row hover and right-aligned tabular numbers. Timestamps show relative time with the absolute time on hover, on one line. JSON details are collapsed into a key/value view.
4. **Semantic status everywhere.** Kind chips (local/remote/virtual), format chips, health dots, job-state and audit-result badges, and severity chips (critical → unknown) with icons, so status is never colour-only. Stop using the warning colour for "admin".
5. **Copy-first developer ergonomics.** Code blocks with a filename label and an inline copy icon button that confirms ("Copied", announced). Copy buttons on digests, paths, package URLs and repo URLs. A one-time secret reveal panel when an API key is created.
6. **A real Home dashboard and Security overview.** Use clickable stat tiles (repositories by kind, storage and dedup savings, blocked downloads in 30 days, pending exception requests, node health, keys expiring), an advisory-DB health card instead of a red raw URL, and a recent-activity feed for admins.
7. **Proper feedback primitives.** Native `<dialog>` confirmations (type-the-name for repository delete), toasts for success, skeleton loaders, and illustrated empty states with a next action.
8. **Calmer forms.** Repository settings and create use a two-column "section description | fields" layout, a sticky save bar that shows unsaved changes, and read-only facts as text instead of disabled selects. Create uses a searchable format picker and kind cards.

---

## 2. Design direction: "Yard Signal"

**Concept.** A stash yard is an ordered grid of containers with signal lights. The identity is:
- **graphite surfaces**
- a **single signal-teal accent** for action and focus of attention
- **amber** for attention
- a faint **grid motif** used only on the sign-in page and empty states

"Futuristic" comes from:
- precise geometry (a strict 4px grid, hairline borders, small radii)
- monospace identifiers
- glowing status dots on dark backgrounds
- crisp motion

It does not come from neon gradients, glassmorphism or animated backgrounds. Nothing in this palette or layout is taken from another product's branding.

**Logo direction.** A simple mark: a 2×2 grid of rounded squares, with one square lit in the accent colour ("the stash"). Keep it as SVG in `public/favicon.svg` and inline in the sidebar. Set the wordmark in the UI font at weight 650 with -0.01em tracking.

### 2.1 Colour tokens

All pairs below were computed with the WCAG 2.1 relative-luminance formula. Ratios are given against the surface where the token is used.

**Neutrals and surfaces**

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg` (canvas) | `#F5F7FA` | `#0B0F14` | page background |
| `--surface-1` | `#FFFFFF` | `#11161D` | cards, table, sidebar, inputs |
| `--surface-2` | `#EEF1F5` | `#18202A` | hover rows, code blocks, segmented control |
| `--surface-3` | `#E4E8EE` | `#212A36` | pressed / selected rows, skeleton shimmer base |
| `--border-subtle` | `#DAE0E8` | `#253041` | dividers, card edges (decorative, no contrast need) |
| `--border-strong` | `#7C879A` | `#67748A` | input and checkbox borders (≥3:1, see below) |
| `--text` | `#0F1722` | `#E6EBF2` | body, headings |
| `--text-muted` | `#4A5567` | `#9BA7B9` | secondary text, column headers, hints |
| `--text-faint` | `#5F6B7E` | `#7F8BA0` | placeholders, meta. Never on `--surface-3` in light |

**Accent ("signal teal")**

| Token | Light | Dark | Use |
|---|---|---|---|
| `--accent` | `#0A7C70` | `#3CD6C2` | primary button background, active nav indicator, focus of attention |
| `--accent-hover` | `#086A60` | `#5FE3D2` | primary hover |
| `--on-accent` | `#FFFFFF` | `#04201C` | text on accent |
| `--link` | `#08695F` | `#62E2D0` | links |
| `--accent-tint` | `#E3F5F2` | `#0F2A27` | selected nav item background, info-ish highlight |
| `--focus` | `#B45309` | `#FFB547` | focus ring (amber, distinct from accent, as today) |

**Semantic** (each has a foreground and a tint background for badges and callouts)

| Role | Light fg / tint | Dark fg / tint |
|---|---|---|
| success | `#13773A` / `#E8F6EC` | `#4ADE80` / `#0F2A1C` |
| warning | `#8A5A00` / `#FFF4DB` | `#FBBF24` / `#2B2210` |
| danger | `#C0262D` / `#FDECEC` | `#FF6B6B` / `#2E1416` |
| info | `#1D5FC2` / `#E8F0FC` | `#6CB6FF` / `#122540` |

**Vulnerability severity scale**

The scale is ordered and distinct from danger. Always render it with a text label and a shape icon (◆ critical, ▲ high, ● medium, ▼ low, ○ unknown), never colour alone.

| Severity | Light fg / tint | Dark fg / tint |
|---|---|---|
| critical | `#B0124A` / `#FCE8EF` | `#FF5C8A` / `#2E1220` |
| high | `#B23C00` / `#FDEEE4` | `#FF8A4C` / `#2E1A0E` |
| medium | `#7F5E00` / `#FBF3D9` | `#F5C542` / `#2A2410` |
| low | `#2B5FB8` / `#EAF1FC` | `#7DB4FF` / `#14223A` |
| unknown | `#5B6678` / `#EEF1F5` | `#A3AEC0` / `#1C232E` |

**Repository kind chips** (identity, not status):
- local = accent tint
- remote = info tint
- virtual = a violet: light `#6B3FC4` on `#F1EBFD`, dark `#B79BFF` on `#211936`. Verify it with the axe test when implemented; it is not part of the computed set below.

**Contrast check (WCAG 2.1 AA; text needs ≥ 4.5:1, UI boundaries and focus need ≥ 3:1)**

Light:
- text on bg / surface-1 / surface-2: 16.8 / 18.0 / 15.9
- muted: 7.0 / 7.5 / 6.7
- faint: 5.0 / 5.4 / 4.8
- link: 6.1 / 6.6 / 5.8
- accent as text on surface-1: 5.1, on bg 4.7
- white on accent: 5.1; white on accent-hover: 6.5
- semantic and severity fg on their tints: 5.1–5.9
- success on surface-2: 5.0
- border-strong on bg / surface-1 / surface-2: 3.4 / 3.6 / 3.2
- focus `#B45309` on bg / surface-2: 4.7 / 4.4

Dark:
- text on bg / surface-1 / surface-2 / surface-3: 16.0 / 15.2 / 13.7 / 12.1
- muted: 7.9 / 7.5 / 6.7
- faint: 5.6 / 5.3 / 4.8 (4.2 on surface-3: avoid)
- link 12.2; accent 10.6
- dark text `#04201C` on accent / accent-hover: 9.4 / 10.9
- semantic and severity fg on their tints: 5.8–9.6
- border-strong on bg / surface-1 / surface-2: 4.1 / 3.8 / 3.5
- focus `#FFB547` on surface-2: 9.4

**Every text pair meets AA, with three rules:**
- Light-theme accent-as-text stays on bg or surface-1. It drops to 4.1 on surface-3.
- `--text-faint` is not used on `--surface-3`.
- Disabled controls (exempt from contrast) also get a `not-allowed` cursor and an explanation.

### 2.2 Typography

- **UI font:** Inter (variable, SIL OFL), self-hosted woff2, Latin subset (~100 KB). Use `font-feature-settings: "cv11", "ss01"` for unambiguous 1/l/I, and tabular numbers in tables.
- **Mono:** JetBrains Mono (OFL) for code, digests, paths, purls, job kinds and audit actions.
- **Fallbacks:** `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif` and `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`.
- The CSP has `font-src 'self'`, so bundling the files through Vite works with no CSP change. If binary size matters more than polish, the system stack alone is acceptable.

**Scale.** The base is 14px for the application and 15px for prose blocks, ratio ~1.2.

| Token | Size / line height | Weight | Use |
|---|---|---|---|
| `--fs-xs` | 12 / 16 | 500 | badges, meta, table captions |
| `--fs-sm` | 13 / 18 | 400 | hints, secondary lines, dense tables |
| `--fs-md` | 14 / 20 | 400 | default UI, tables, inputs |
| `--fs-lg` | 16 / 24 | 500 | card titles, prose |
| `--fs-xl` | 20 / 28 | 600 | section headings (h2) |
| `--fs-2xl` | 24 / 32 | 650 | page title (h1) |
| `--fs-3xl` | 30 / 36 | 650 | stat tile values |

Labels drop from 600 to 500 weight. Today almost everything is bold, which flattens the hierarchy. Column headers are `--fs-xs`, uppercase, `letter-spacing: .04em`, in muted colour.

### 2.3 Spacing, radius, elevation, layout

- **Spacing (4px grid):** `--sp-1` 4, `--sp-2` 8, `--sp-3` 12, `--sp-4` 16, `--sp-5` 20, `--sp-6` 24, `--sp-8` 32, `--sp-10` 40, `--sp-12` 48.
- **Radius:**
  - `--r-sm` 4px: badges, checkboxes
  - `--r-md` 6px: inputs, buttons
  - `--r-lg` 10px: cards, dialogs
  - `--r-full`: status dots and avatars only
  - Badges become rounded rectangles (4px), not pills. This gives a more technical feel and clearer separation from buttons.
- **Elevation:** almost flat, with hairline borders.
  - `--shadow-1` (cards in light): `0 1px 2px rgb(15 23 34 / .06)`
  - `--shadow-2` (menus, popovers): `0 4px 16px rgb(15 23 34 / .12)`
  - `--shadow-3` (dialogs): `0 16px 48px rgb(15 23 34 / .24)`
  - In dark, shadows are nearly invisible. Elevation is expressed by a lighter surface step plus a 1px `--border-subtle` top highlight (`inset 0 1px 0 rgb(255 255 255 / .04)`).
- **Control heights:** 32px (default, dense app), 36px (comfortable), 28px (in tables). Touch targets stay ≥ 24×24 (WCAG 2.2 target size). On coarse pointers (`@media (pointer: coarse)`) controls grow to 40px.
- **Layout:** the sidebar is 240px (collapsed 64px). Content max width is 1440px for tables and 880px for forms and prose, with 24px gutters (16px on mobile). This replaces today's centred 1200px column, which leaves large empty side margins on wide screens yet wraps the audit log on narrower ones.
- **Density toggle** (comfortable/compact) in the user menu: it sets `data-density` on `<html>` and switches row height between 40px and 32px.

### 2.4 Iconography

- **Lucide** (ISC licence): 1.5px stroke, 16px in tables and buttons, 20px in nav.
- Use either `lucide-react` (tree-shaken, ~1 KB per icon) or ~35 SVGs vendored into an `Icon` component with the ISC notice. Prefer vendoring to keep zero runtime dependencies.
- Core set: folder, file, package, boxes, search, shield-check, shield-alert, users, user, key-round, settings, server, hard-drive, list-checks, scroll-text, upload, download, copy, check, trash-2, lock, rotate-ccw, play, eye, chevron-right, more-horizontal, sun, moon, monitor, log-out, plus, x, external-link, filter, arrow-up-down.
- **Formats:** do **not** use the ecosystems' trademark logos. Use a neutral **format chip**: a mono lowercase label (`npm`, `maven`, `docker`) with a small package glyph. If more distinction is wanted later, give each of the 25 formats a stable hue from a 12-step categorical ring, applied only to the chip's left 3px bar.

### 2.5 Motion

- Durations: `--dur-1` 120ms (hover, press), `--dur-2` 180ms (menus, toasts, tabs indicator), `--dur-3` 240ms (dialogs, drawers).
- Easing: `cubic-bezier(.2,.8,.2,1)` for enter, `cubic-bezier(.4,0,1,1)` for exit.
- Allowed motion:
  - opacity and transform (≤ 8px translate) on overlays
  - the tab underline sliding
  - the skeleton shimmer
  - the "Copied" check swap
  - a slow 2s pulse on a *live* status dot (node heartbeat), only in the healthy-recent state
- Not allowed: page-level transitions, parallax, animated gradients, any motion that delays data.
- `@media (prefers-reduced-motion: reduce)` sets all durations to 0 and stops the pulse and shimmer.
- Disable transitions during a theme switch. Add a `.theme-switching` class for one frame so colours do not animate.

---

## 3. Theme mechanics

**What exists today**
- `theme.ts` stores `stashyard.theme` in `localStorage` and sets `data-theme` on `<html>`. "System" removes it.
- `styles.css` has three colour blocks: light `:root`, `@media (prefers-color-scheme: dark) :root:not([data-theme=light])`, and `:root[data-theme=dark]`. The dark values are duplicated.
- `main.tsx` calls `applyTheme(savedTheme())` *inside the module bundle*. Module scripts are deferred, so a user who chose Dark on a light OS (or the reverse) sees a flash of the wrong theme on every load.
- The toggle is a text button that cycles through system → light → dark.

**Proposed**

1. **One token block using `light-dark()`.** Supported in Chrome/Edge 123+, Firefox 120+ and Safari 17.5+; fine for an admin tool, with a fallback below.
   ```css
   :root { color-scheme: light dark; --bg: light-dark(#F5F7FA, #0B0F14); --text: light-dark(#0F1722, #E6EBF2); /* … */ }
   :root[data-theme="light"] { color-scheme: light; }
   :root[data-theme="dark"]  { color-scheme: dark; }
   ```
   `color-scheme` drives `light-dark()`, native form controls, scrollbars and `<dialog>` backdrops at once. The duplication goes away.

   Fallback if older browsers must be supported: keep the two-selector pattern but generate it from one list (a tiny build-time script), or define the dark set once in `:root[data-theme=dark]` and have the bootstrap script always resolve "system" to a concrete `data-theme`. Then no media-query copy is needed.
2. **No-flash bootstrap that respects the CSP** (`script-src 'self'`: no inline scripts). Add `web/public/theme-init.js` (~10 lines, served at `/ui/theme-init.js`). Load it as a *classic, blocking* script in `index.html` `<head>`, before the stylesheet:
   ```html
   <script src="/ui/theme-init.js"></script>
   ```
   ```js
   (function () {
     var t = null; try { t = localStorage.getItem("stashyard.theme"); } catch (e) {}
     if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
     var d = null; try { d = localStorage.getItem("stashyard.density"); } catch (e) {}
     if (d === "compact") document.documentElement.dataset.density = d;
   })();
   ```
   `main.tsx` then no longer needs `applyTheme` at startup. Keep `<meta name="color-scheme" content="light dark">`. Add two `<meta name="theme-color">` tags with `media` queries so mobile browser chrome matches.
3. **`theme.ts` additions**
   - A `useTheme()` hook backed by `useSyncExternalStore`, listening to the `storage` event so other tabs follow, and to `matchMedia("(prefers-color-scheme: dark)")` so the *resolved* theme is known (useful for the toggle icon).
   - Wrap `localStorage` in try/catch (private modes).
   - Add the one-frame `.theme-switching` class.
4. **Controls**
   - Top bar: an icon button (sun / moon / monitor) that opens a 3-item menu (System, Light, Dark) with a check on the current choice. Its accessible name is "Theme: Dark", with `aria-haspopup="menu"`.
   - User menu: the same choice as a segmented control, next to Density, plus a "Time: relative / absolute (UTC / local)" preference.
   - Keep "system" as the default.
   - Keep the existing axe e2e test, which emulates both schemes. Add one run with `data-theme` forced opposite to the OS, to cover the explicit-choice path.

---

## 4. Screen-by-screen review

### 4.0 Cross-cutting issues (apply everywhere; not repeated per screen)

**Shell and navigation** (every screenshot)
- The 8 top-level items mix everyday work (Repositories, Search), governance (Security), administration (Users, Groups, Permissions, System) and personal items (API keys) at one level. The admin items sit before "API keys", which every user needs.
- The active item is a heavy filled blue pill that competes with primary buttons (see 03, where the active-nav pill and the "Create repository" button carry the same visual weight).
- "Theme: system" and "Sign out" are underlined links that look like content. The username "admin" is a link with no affordance.
- No brand mark, no environment or version indicator, no global search box.
- **Change:**
  - Left sidebar with groups:
    - *Artifacts*: Home, Repositories, Search
    - *Security*: Overview, Blocked, Exceptions
    - *Administration* (admins only): Users, Groups, Permissions, System
  - Bottom of the sidebar: API keys, plus node name and version in faint mono (`vm-5550 · d5e7155`).
  - The active item gets an accent-tint background, a 2px accent bar on the left, and text in `--text`.
  - Top bar: breadcrumbs (`Repositories / files / releases / 1.0.0`), a global search field (`/` to focus, `⌘K` for the palette), the theme button, and an avatar-initials user menu (Account, API keys, Theme, Density, Sign out).
  - Mobile (<760px): the sidebar becomes an off-canvas drawer (native `<dialog>` with `showModal()` for focus trapping). Keep the existing `aria-controls` / `aria-expanded` pattern and the e2e expectation that the username link is reachable inside "Main" navigation (update that test accordingly).

**Page header**
- Today, h1 is 1.6rem with badges glued on (04/05) and actions far right.
- **Change:** a `PageHeader` component with:
  - an optional icon tile (32px, surface-2, rounded)
  - the title
  - a meta line (chips, URL with copy, description)
  - right-aligned actions: one primary, the rest secondary or in a "⋯" menu
  - tabs directly underneath, sharing the header's bottom border

**Links**
- Everything is underlined. Inside tables this produces striped noise (03, 20).
- **Change:** in tables, nav, breadcrumbs and cards, links are `--text` colour with weight 500, underlined on hover and focus. In prose, keep underlines (WCAG 1.4.1). Table links are identified by position and the row hover affordance, so this is compliant.

**Tables** (03, 04, 05, 11, 14–16, 18–21)
- Body text is 16px with ~0.45rem padding, so rows are tall yet visually cramped.
- Headers are bold black, the same weight as the data.
- Empty columns are kept (Description in 03, Groups in 14, "From single sign-on" in 15).
- No sort, no counts, no pagination indicator. Absolute dates wrap to three lines (21).
- **Change:** a `DataTable` pattern:
  - 14px text, 40/32px rows (density), headers in `--fs-xs` uppercase muted
  - a sticky header inside the scroll region
  - sortable columns (`aria-sort`)
  - row hover on `--surface-2`, and the whole row clickable when it has one primary link (the link still holds the semantics; the row gets the cursor)
  - numbers right-aligned and tabular
  - a `<Timestamp>` component: relative text, absolute UTC in `title` and in `<time dateTime>`, `white-space: nowrap`
  - empty columns hidden when every value is empty, or descriptions shown as a muted second line under the name
  - a footer with "N items" and pagination when truncated (the Browse API already has `truncated`)

**Buttons**
- Only three styles exist (primary, default outlined, danger outlined), all the same size.
- A disabled primary (09 "Save policy") is a washed-out blue that reads as "loading" rather than "nothing to save".
- **Change:**
  - Variants: primary (accent), secondary (surface-1 with border-strong), ghost (transparent, for toolbars), danger (solid danger, only inside confirmation dialogs), danger-ghost (red text, for "Delete…" entry points).
  - Sizes sm/md, plus `IconButton` (square, with `aria-label` and a tooltip).
  - A loading state (spinner plus label kept, `aria-busy`).
  - Disabled buttons get a hint (e.g. "No changes to save").

**Badges**
- Every badge is a grey outlined pill (kind, format, "service").
- "admin" uses the warning colour, which implies something is wrong.
- Health and policy badges are green, but there is no shared vocabulary.
- **Change:** `Badge` with `tone = neutral | accent | info | success | warning | danger | critical | high | medium | low | unknown`, plus an optional leading icon or dot.
  - `KindChip`: local (hard-drive icon), remote (cloud icon), virtual (layers icon).
  - `FormatChip`: mono.
  - `StatusDot` for health.
  - Roles: admin = accent tint with a shield icon; service account = info tint with a bot icon.

**Forms** (07, 08, 09, 10, 14, 17, 22)
- Labels are bold. Every field is full width regardless of the expected value: a 60-character input for "Group name", a full-width "Maximum upload size in bytes".
- Placeholders look like values (09: "02:00", "1d", "90d", "10GiB" are barely distinguishable from the real "30d").
- `fieldset` + `legend` boxes nest three deep (08 "Severities that count" inside "Vulnerability policy").
- **Change:**
  - Fields get sensible widths (`size` classes: xs 8ch, sm 16ch, md 32ch, full).
  - Placeholders use `--text-faint` and an "e.g." prefix ("e.g. 90d"), and the hint says "Empty = server default (90d)".
  - Settings sections use the two-column pattern (left: title and explanation; right: fields), not nested boxes.
  - Byte sizes use a number input with a unit select (MiB/GiB).
  - Checkbox groups that are really sets (severities, actions) use toggle chips.
  - Long forms get a sticky footer bar: "Unsaved changes · Discard · Save".

**Empty states** (07, 09, 13, 17, 23)
- The dashed grey box with one sentence reads as a placeholder, not a designed state.
- **Change:** an `EmptyState` component: a 40px outline icon on a faint grid tile, a title, one line of explanation and a primary action when one exists. Examples:
  - "No API keys yet · Create a key to use with npm, Maven, Docker… · [Create key]"
  - "Nothing blocked in the last 30 days · Your policy: block critical, high · [View policy]"
  - Positive empty states use the success tone.

**Loading and errors**
- `<Loading/>` is a "Loading…" paragraph, so layout jumps when data arrives.
- **Change:** a `Skeleton` component (table rows, stat tiles, key/value lists) with `aria-busy` on the region. Keep a visually hidden "Loading…" status so the e2e assertion `getByText("Loading…")` keeps working, or update the test to wait for `aria-busy=false`.
- Errors: keep the `Notice` component (good `role=alert`), and add a title, a short human message, a collapsible "Details" with the raw text, and a Retry button.

**Confirmations**
- `confirmed()` uses `window.confirm`. It is unstyled, cannot be themed, and offers no "type to confirm".
- **Change:** a `ConfirmDialog` on native `<dialog>`, which handles focus and Escape. It states what happens, has a danger button labelled with the verb ("Delete repository"), and for irreversible repository or trash purges asks the user to type the name.

**Success feedback**
- Today it is an inline `Notice` that is easy to miss after a scroll.
- **Change:** a toast region (bottom-right, `role=status`, auto-dismiss 5s, pause on hover or focus, max 3) for "Saved", "Copied", "Key revoked". Inline notices stay for errors in forms.

**Times:** pick one convention: relative in tables, absolute in detail views, user preference for UTC or local. The schedule field already says "At (UTC)", which is good; show the local equivalent next to it.

**Responsiveness:** the stat grids and forms already reflow. Add:
- table column priority (hide Updated and Size below 640px, show them in a second line)
- the mobile drawer
- `PageHeader` actions collapsing into a "⋯" menu

### 4.1 Screen 01: Sign in
- **Works:** minimal, correct autocomplete attributes, SSO buttons supported (not visible in the sample), LDAP hint.
- **Problems:**
  - The form floats top-left of centre on an empty white canvas, with no logo or product context.
  - The "Sign in" button is narrow and left-aligned under full-width fields.
  - No password-visibility toggle.
  - When SSO providers exist, they appear *below* as generic `.button` links under an h2 "Or sign in with", which is visually weaker than the local form even though SSO is usually the main path in companies.
- **Changes:**
  - Centred 400px card on `--bg` with the faint yard-grid motif.
  - The logo mark and wordmark above, with the server's display name or URL as a muted line.
  - SSO buttons first when configured: full-width secondary, provider name plus a generic key icon (no third-party logos).
  - Then an "or" divider, then the local form with a full-width primary button, a "Show password" toggle and a Caps Lock warning.
  - Footer: version in faint mono.
  - Errors appear in the card, above the fields.

### 4.2 Screen 02: Home
- **Works:** search is front and centre; stats exist.
- **Problems:**
  - "Welcome, admin" uses the h1 for a greeting instead of something useful.
  - The four stat tiles are not clickable and are low-value (3 local, 4 remote, 1 virtual).
  - Actions are a row of underlined links with middle dots.
  - "Stashyard d5e7155 on node vm-5550" is a floating sentence.
  - 60% of the viewport is empty.
- **Changes:** an "Overview" dashboard.
  - Row 1: large search (with a format/repository scope dropdown) and a "Set up a client" shortcut.
  - Row 2: clickable stat tiles, each linking to its page:
    - Repositories (with a small kind split bar)
    - Storage used (with dedup savings %)
    - Artifacts
    - Blocked downloads in 30 days (danger tone if > 0)
    - Pending exception requests (warning tone if > 0; for users with `scan-exception`)
    - Nodes healthy N/N (admins)
  - Row 3, two columns:
    - "Recent repositories" or pinned favourites, with kind and format chips, each with a "Set me up" quick link
    - for admins, "Recent activity" (the last 8 audit events, compact); for non-admins, "Your API keys" with expiry badges
  - Keep the h1 as "Overview". Move the greeting into the user menu.

### 4.3 Screen 03: Repositories
- **Works:** filter by name and kind; a clear primary action.
- **Problems:**
  - The filter fields have tall stacked labels and take 110px of height.
  - The Description column is empty for every row and takes 25% of the width.
  - Format is plain text and kind is a grey pill, so the three kinds are indistinguishable at a glance.
  - No artifact count, size, last activity or URL.
  - Rows link only through the name.
- **Changes:**
  - Toolbar in one row: a search input with an icon and a visually hidden label, a segmented control "All 8 · Local 3 · Remote 4 · Virtual 1", a format multi-select and a sort.
  - Columns: Name (bold, with the description as a muted second line), Format chip, Kind chip, Artifacts, Size, Updated, and a "⋯" menu (Copy URL, Set me up, Settings).
  - For remote repositories, show the upstream host as muted mono under the name.
  - Optional grid/card view toggle for small installations.
  - Empty state for no repositories: "Create your first repository" plus a link to docs.

### 4.4 Screens 04/05: Repository → Browse (remote npm, local generic)
- **Works:** tabs per capability (and Upload correctly hidden on remote and virtual), sizes right-aligned, artifact counts.
- **Problems:**
  - The breadcrumb root is a lone underlined "npm-remote" / "files" link that repeats the title and looks orphaned.
  - "Search this repository" is a second floating link.
  - Folders have no icon; "(2 artifacts)" in parentheses competes with the name.
  - All rows say "45 seconds ago".
  - The header badges `npm` and `remote` look like buttons.
  - Nothing shows the client URL, the upstream (for remotes) or repo-level stats.
- **Changes:**
  - Repository `PageHeader`: icon tile; name; Format and Kind chips; the client URL in mono with a copy button; for remotes, "Proxies registry.npmjs.org · cache TTL …"; for virtuals, "Serves: npm-local → npm-remote" as linked chips.
  - Right side: a "Set me up" primary button (the most common action), with Upload/Settings in the tabs.
  - Path bar: a breadcrumb starting with a folder-root icon, an in-folder filter input on the right and "Search repository" as a ghost button with an icon.
  - Table: icon + name, a muted Items column, Size, Updated (Timestamp), with whole-row hover. Files open the artifact page.
  - Virtual repositories (today an ordered list): show member cards in resolution order with arrows, each with kind chip and size.

### 4.5 Screen 06: Set me up
- **Works:** concrete, tested snippets with the real URL; per-format titles; explains authentication.
- **Problems:**
  - Each block has a large standalone "Copy" button *below* it, which doubles the page height. There is no copied feedback; `navigator.clipboard?.writeText` fails silently on plain http, which is the case in this screenshot (127.0.0.1 is a secure context, but LAN http hosts are not).
  - The h2 headings are as large as section titles.
  - The API keys link is a raw `<a href="/ui/tokens">`, a full page reload instead of the router `Link`.
  - `${STASHYARD_API_KEY}` is not highlighted as "replace me".
- **Changes:**
  - `CodeBlock` component: a header strip with the filename or shell label (`.npmrc`, `shell`), and a copy icon button in the header that turns into "✓ Copied" for 2s and announces it via `aria-live`. Fall back to selecting the text with a "Press Ctrl+C" hint when the Clipboard API is unavailable.
  - Highlight placeholders (`${…}`, `$USER`) with an amber underline and a tooltip "Create an API key".
  - Number the steps (1 Configure, 2 Install, 3 Publish).
  - Where a format has several clients (npm/pnpm/yarn, pip/uv, Maven/Gradle), use client tabs that remember the last choice in `localStorage`.
  - A side note card: "Need a key? [Create API key]". Use `Link`.

### 4.6 Screen 07: Upload
- **Works:** format-aware behaviour (per the docs); a helpful folder hint; per-file progress (in code).
- **Problems:**
  - The native file input ("Choose Files / No file chosen") with a dashed border looks unfinished and differs per browser and theme.
  - There is no drop target.
  - The Folder field spans 1,900px for a short path.
  - Nothing previews where a file will land.
- **Changes:**
  - A large drop zone (160px, dashed `--border-strong`, upload icon, "Drop files or browse"). The real `<input type=file>` stays visually hidden but focusable, with the label as the click target. The drag-over state uses an accent border and tint.
  - The folder input is md-width, with path autocomplete from the tree API.
  - A file list with name, size, detected type, the destination path preview (`files/releases/1.0/app.tgz`), validation errors inline per file, and a `<progress>` bar per file.
  - A summary toast when done, with links to the uploaded artifacts.
  - For client-only formats (npm, docker…), an `EmptyState`: "Publish npm packages with `npm publish` · [Set me up]".

### 4.7 Screen 08: Repository → Settings
- **Works:** logical grouping; "Anything left unset follows the server-wide policy"; a separate delete section.
- **Problems:**
  - The page is very long, with a single Save at the bottom.
  - Format and Kind are disabled selects. They look editable but greyed, while Name, which also cannot be changed, is an *editable-looking* input with a hint saying so.
  - "Maximum upload size in bytes" is a raw number.
  - "Severities that count" is a nested fieldset with a vertical checkbox list.
  - Allowed/Denied licenses are free-text comma lists.
  - The delete zone is visually the same as the rest, with only the button outlined red.
- **Changes:**
  - Read-only facts (Name, Format, Kind, created) in a summary strip at the top, as text with chips.
  - Sections in the two-column layout: General, Uploads, Vulnerability policy, Licenses, Danger zone. Add a small in-page section nav on wide screens.
  - The upload size takes a number plus unit.
  - Mode is a segmented control (Server default / Report / Block) with a one-line description of each.
  - Severities are toggle chips using the severity colours and icons, with "Using server default: critical, high" shown when not overridden.
  - Licenses use a token input with SPDX id autocomplete (a static list is enough).
  - A sticky save bar appears when the form is dirty.
  - Danger zone: a card with a danger border and tint; "Delete repository…" opens the type-the-name dialog, which states the artifact count and size.

### 4.8 Screen 09: Repository → Cleanup
- **Works:** excellent functional model (ordered rules, criteria, dry-run preview, run history, trash). Hints are clear.
- **Problems:**
  - Placeholder versus value confusion (see 4.0).
  - "1. Rule 1" is the default title even though the rule has an empty Name.
  - The Up button is disabled with no Down button; Remove sits next to it at the same weight.
  - The bottom action row puts Preview (secondary), Save policy (disabled primary) and Run now (red outline) together. The destructive action sits next to Save and has equal prominence.
  - "Refresh" for run history is a full button above an empty state.
- **Changes:**
  - Each rule card shows a **summary line** when collapsed: "Clean up `snapshots/**` · uploaded > 30d · not downloaded 90d · keep total < 10 GiB". Cards expand to edit.
  - The card header holds a drag handle plus Move up / Move down icon buttons (keyboard accessible) and a "⋯" with Duplicate and Remove.
  - Default rule: a compact final card labelled "Everything else", styled as the terminal step of the ordered list.
  - Action bar: Preview (secondary, eye icon) and Save (primary), shown in the sticky save bar when dirty. Run now moves to the page header as a ghost-danger button "Run now…" that opens a confirm dialog showing the preview counts ("Deletes 14 artifacts, 230 MiB, moved to trash for 14 days").
  - The preview result renders as a table with totals and a "Matched by rule" column.
  - Run history is a table with status badges, duration, deleted count and size, auto-refreshing while a run is active.

### 4.9 Screen 10: Create repository
- **Works:** the same component as settings (consistent), good hints.
- **Problems:**
  - Format is a 25-item native select; the most important choice is the least visible.
  - Kind is a select with explanatory text inside the option ("Local: stores uploads").
  - The vulnerability policy is shown at full weight even though most people keep the defaults.
  - Kind-specific fields (remote URL, virtual members) are not visible in this screenshot until kind changes, so the form shape changes under the user.
- **Changes:**
  - Step 1 on the same page: a **format picker grid** (4–6 columns of format chips with a search box, grouped: Containers, JavaScript, JVM, Python, OS packages, Infrastructure, ML, Other).
  - Step 2: **kind cards** (Local / Remote / Virtual), each with an icon and a one-line explanation; the selected card gets an accent border.
  - Step 3: name, with live validation and a preview of the resulting client URL, then kind-specific fields.
  - "Advanced: vulnerability policy, upload limits" collapses as a `<details>` styled as a section ("Uses server defaults").
  - A summary card on the right (desktop) restates the choices.
  - The primary "Create repository" button sits in the sticky footer.

### 4.10 Screen 11: Search
- **Works:** repository and path results with the purl as a muted second line; size and updated.
- **Problems:**
  - No result count, no highlight of the matched text, no filters.
  - The query input is narrow (450px) for long purls.
  - Path and purl are not monospace, so `lodash/-/lodash-4.17.21.tgz` is hard to scan.
- **Changes:**
  - A full-width search field with a clear button.
  - A result count and query echo ("1 result for "lodash"").
  - Filter chips for repository, format and kind.
  - Matched substrings in `<mark>` (accent-tint background).
  - Path and purl in mono, with copy-purl on row hover.
  - Keyboard: ↑/↓ to move, Enter to open.
  - Empty state: "No artifacts match · Search matches path or package URL substrings (min 2 chars)".

### 4.11 Screen 12: Security → Overview
- **Works:** policy is visible; the advisory DB table has the right columns; a manual refresh exists.
- **Problems:**
  - The DB error is a long red raw string (`GET https://…/none/all.zip: HTTP 404`). It is alarming and unexplained, with no "last successful update".
  - The ecosystem "none" with 0 advisories looks like a configuration bug and is not called out as one.
  - "Mode: block" and severities are plain definition-list text.
  - "Refresh now" sits alone between heading and table.
- **Changes:**
  - Four status cards at the top:
    - **Policy**: a "Block" badge, the counted severity chips, only-fixed, and a link to the docs on per-repository overrides
    - **Advisory database**: a status dot (Healthy / Stale / Failing), the last successful update, the next scheduled check and a "Refresh now" button inside the card
    - **Blocked (30d)**: count with a sparkline if data allows
    - **Open requests**: count with a link
  - The ecosystems table gets a status badge column ("Failing: HTTP 404"), with the raw error in an expandable row and a hint ("Is the ecosystem name correct?").

### 4.12 Screen 13: Security → Blocked downloads
- **Works:** the "reported only" filter exists; the window is stated (30 days).
- **Problems:** the checkbox filter floats alone; the empty state is a neutral dashed box for what is good news.
- **Changes:**
  - Toolbar: a segmented "Blocked / Blocked + reported", a repository filter and a time range.
  - Positive empty state (shield-check icon, success tone).
  - When populated: table rows with the artifact (mono), repository chip, worst severity chip, CVE count, the client (user/key) and time, plus a "Request exception" row action.

### 4.13 Screen 14: Users
- **Works:** service accounts are distinguished; last sign-in is shown; good hint for SSO-only users.
- **Problems:**
  - The "Add a user" form is always open under the table, so the page is half form.
  - The Name and Groups columns are mostly empty.
  - The "admin" badge uses the warning palette.
  - Username links are underlined.
- **Changes:**
  - Page header action "Add user" opens a right-side drawer with the same fields: account type as a segmented control (Person / Service account), and a password field with a generate button.
  - Table: avatar initials + username (bold) with the display name as a muted second line; role chips (Admin = accent with shield; Service = info with bot); Source chip (local / LDAP / OIDC / SAML); Groups as up to 3 chips plus "+N"; Last sign-in Timestamp; a "⋯" menu (Reset password, Disable, Delete…).
  - Search and a source filter above the table.

### 4.14 Screen 15: Groups
- **Problems:**
  - The inline "Add a group" form takes only a name; the description must then be edited elsewhere.
  - "From single sign-on" is an empty column.
  - Members show "0" with no affordance to add members.
- **Changes:**
  - The "Add group" drawer takes name, description and members (multi-select with avatars).
  - Table: name and description stacked; a member avatar stack with a count; an SSO chip ("OIDC claim: dev") only where present; the permission targets referencing the group as chips. This answers "what can this group do?".

### 4.15 Screen 16: Permission targets
- **Works:** a clear explanatory sentence on the implication hierarchy.
- **Problems:**
  - "Repositories: *" and "Paths: all" are terse.
  - Grants are a semicolon-joined sentence ("ci-publisher: read, deploy; group developers: read"), which is hard to scan once real data grows.
- **Changes:**
  - Repositories: "All repositories" (a chip with an asterisk icon) or chips of names.
  - Paths: "All paths" or mono pattern chips.
  - Grants: one chip per principal (user or group icon + name) followed by action pills (read · deploy · delete · manage), with the highest action emphasised.
  - Detail page: a **matrix editor** (principals as rows, actions as columns, checkboxes that auto-check the implied actions and show them as "implied" in a lighter state), with a "Test access" helper (user + repository + path → effective actions).

### 4.16 Screen 17: API keys
- **Works:** a clear explanation of usage; expiry choice; read-only and repository limits.
- **Problems:**
  - Two identical "No API keys." dashed boxes (Your keys / All keys) look like a rendering bug.
  - The create form is always expanded.
  - "Limit to repositories" is free text.
  - Admin "All keys" has the same visual weight as personal keys.
- **Changes:**
  - Tabs "My keys" and "All keys" (admin).
  - Empty state with a "Create key" CTA.
  - Create opens a dialog: name; repository multi-select (chips); expiry as quick options (30 / 90 / 365 days / server default) showing the resulting date; read-only toggle.
  - On success, a **one-time reveal panel**: the secret in mono with a copy button and a warning tone "You won't see this key again", plus ready snippets (`export STASHYARD_API_KEY=…`, an `.npmrc` line) and a "Done" button that requires explicit dismissal.
  - Table: name, scopes chips, created, last used, expiry badge (neutral > 30 days, warning ≤ 30, danger ≤ 7, matching the banner logic), "Rotate" and "Revoke…" actions.

### 4.17 Screen 18: System → Nodes
- **Works:** health badge, heartbeat time, version.
- **Problems:**
  - The intro paragraph mixes the serving node, version, schema and a 25-item format list in one prose sentence.
  - The version is shown twice ("d5e7155 (d5e7155)").
  - With HA there is no cluster-level summary (are versions consistent? how many nodes are healthy?).
- **Changes:**
  - Cluster summary strip: "1/1 healthy", version (one line; flag mixed versions with a warning badge "2 versions running"), schema 7, and "This page served by vm-5550".
  - Nodes as a table or cards: a status dot with a live pulse when the heartbeat is < 15s old, name in mono, version, uptime (instead of "Started" alone), last heartbeat, and the address if available.
  - "Supported formats" moves into a collapsible card as a chip grid.

### 4.18 Screen 19: System → Jobs
- **Works:** a summary by kind and state; recent jobs; a state filter.
- **Problems:**
  - States are plain text ("succeeded" ×26). A failure would not stand out.
  - Created and Finished are both relative, so duration is not visible.
  - Attempts "1/5" is shown on every row.
  - The summary table repeats one state.
  - Job kinds are prose font.
- **Changes:**
  - Stat strip by state (Queued, Running, Succeeded, Failed, Dead) with counts; clicking one sets the filter.
  - State badges (running = info with a spinner icon, failed = danger, succeeded = success, quiet).
  - Kind in mono; a Duration column; Attempts shown only when > 1 (warning tone).
  - Expandable rows for errors.
  - "Auto-refresh every 5s" toggle in place of the Refresh button.
  - Pagination.

### 4.19 Screen 20: System → Storage
- **Works:** good stats (deduplicated vs logical, blobs, trash) and a per-repository table.
- **Problems:**
  - The "Run garbage collection" button is inline at the end of a sentence, misaligned.
  - The dedup saving is not computed for the user.
  - Kind is shown as "npm remote" text.
  - The Trash column is all dashes.
  - There is no visual proportion of size.
- **Changes:**
  - Stat tiles: Stored, Logical, **Dedup savings** (%), Blobs, Artifacts, In trash.
  - GC in the page header actions, with "Last run: 2 h ago, freed 0 B".
  - Table with Format and Kind chips and a size column with an inline proportional bar. Use a `<meter>` or a div whose width is set through the CSSOM: React `style` is set via the DOM, which the existing CSP comment confirms is allowed.
  - Hide the Trash column when every value is empty.

### 4.20 Screen 21: System → Audit log
- **Works:** filters; CSV export; actor IP; complete details.
- **Problems:**
  - "When" wraps to three lines.
  - Targets break mid-word (`libs-release/com/exam ple/…`).
  - Details are raw JSON with 64-character digests, so each row is 2–8 lines tall.
  - The Result column shows "ok" as text.
  - "Download as CSV" is a link below the filters.
  - The filter needs an explicit button.
- **Changes:**
  - A one-line timestamp in mono `2026-12-12 05:18:41` (tooltip: relative and timezone).
  - Actor plus IP as a muted second line (kept).
  - Action as a mono chip grouped by family colour (auth.*, artifact.*, repository.*, system.*; neutral hues).
  - Target in mono with middle truncation (`libs-release/…/billing-core-2.4.0.jar`) and the full value in a tooltip and on copy.
  - Result badge (ok = success dot, denied = warning, error = danger).
  - Details: one-line summary (`digest sha256:1c47…c223 · size 48.8 KiB`) with an expand chevron that opens a key/value panel, plus a "Copy JSON" button.
  - Toolbar: filters apply on Enter or debounce, a time-range preset and "Export CSV" as a secondary button with a download icon.
  - Sticky header, pagination or "Load more".

### 4.21 Screen 22: Account
- **Works:** clear, honest data; "Manage your API keys" link.
- **Problems:**
  - En dashes for missing name and email look like data.
  - The password fields are 1,960px wide.
  - There are no preferences.
- **Changes:**
  - A profile card: avatar initials, display name or "No display name set" in muted italic, email, sign-in source chip, admin chip, group chips.
  - Password form at sm/md width, with a strength hint and show/hide.
  - A new **Preferences** card with theme (segmented), density, time display (relative/absolute, UTC/local) and the default client tab for Set me up. Store these in `localStorage`; they could later go server-side.

### 4.22 Screen 23: Artifact detail
- **Works:** complete metadata; breadcrumbs; a clear Download primary; a "passes the policy" badge.
- **Problems:**
  - Delete (red outline) sits right next to Download with similar prominence.
  - "Place legal hold" is a peer button.
  - The digest and path have no copy affordance; the digest is a long line.
  - "Downloads: 0, last never" is awkward.
  - Scan results show a badge followed by plain text "Policy mode: block." and then a dashed empty box.
  - There is no tab structure for the SBOM and package-level data that the docs list.
- **Changes:**
  - Header: a file-type icon tile, name, breadcrumb (repo chip / folders), and meta chips (size, content type, legal-hold lock badge when held).
  - Actions: Download (primary) with a split menu (Copy download URL, Copy curl command), plus a "⋯" with Place legal hold and Delete….
  - Two-column body:
    - left: a "Details" key/value list with copy buttons on Path, Digest (middle-truncated mono), purl; "Uploaded 5:18 AM by admin"; "Downloads: 0 (never downloaded)"
    - right: a **Security panel** with a verdict banner (✓ Passes policy, success tint; or ✕ Blocked, danger tint, with the reason), severity count chips and "Scanned 2 min ago against advisory DB updated …"
  - Tabs below: Vulnerabilities (table with severity chip, ID linking out, fixed version), SBOM (component table plus download in SPDX/CycloneDX), Versions (other versions of the package).

---

## 5. New or improved components and patterns

Only patterns this product needs. All of them can be built in plain React and CSS, about 30–150 lines each.

| Component | Why for Stashyard | Notes |
|---|---|---|
| **AppShell** (Sidebar, TopBar, UserMenu) | Grouped IA; admin vs user separation; room for search | Native `<dialog>` for the mobile drawer; native `popover` attribute or a small menu hook for menus |
| **PageHeader** | Consistent title, meta, actions and tabs | Replaces `Page`; keeps the single h1 |
| **Breadcrumbs** | Deep repository paths, artifact → folder → repo | Generalise the existing `.breadcrumbs`; truncate the middle on mobile |
| **CommandPalette** (`⌘K`) | Power users jump to a repository, artifact search, users and settings pages; actions ("Create API key", "Toggle theme") | Fuzzy match over the cached repository list plus static routes; `role=dialog` + `combobox`/`listbox` pattern; ~200 lines |
| **Global search field** | Search is the second most used function | `/` focuses it; Enter goes to `/search?q=` |
| **DataTable** | 12 tables share needs | Sort, sticky header, density, row hover/click, column hiding, empty and skeleton states, "N items" footer |
| **Timestamp** | Relative/absolute consistency | `<time>` + title; honours the preference |
| **Badge / KindChip / FormatChip / SeverityChip / StatusDot** | Semantic vocabulary | Icon + text always |
| **StatTile** | Home, Storage, Security, Jobs | Optional link, tone, delta, mini bar |
| **CodeBlock + CopyButton** | Set me up, key reveal, digests, URLs | Clipboard fallback for insecure http; `aria-live` "Copied" |
| **KeyValue list** | Artifact, account, policy | Copy per row; mono option; middle truncation |
| **EmptyState** | Every list | Icon, title, text, action; positive variant |
| **Skeleton** | Every async view | Respects reduced motion |
| **Toast** | Save, copy, revoke, upload done | Single live region; max 3 |
| **ConfirmDialog** | Replaces `window.confirm` (Users, Tokens, Trash, Security) | Type-to-confirm option; danger button labelled with the verb |
| **Drawer** | Add user/group/key without leaving the list | Native `<dialog>` positioned right |
| **SegmentedControl, ToggleChips, TokenInput, SizeInput** | Filters, severities, licences, byte sizes | Built on radio/checkbox semantics |
| **DropZone** | Upload | Wraps the hidden file input; keyboard accessible |
| **StickySaveBar** | Settings, Cleanup, Permissions | Appears when dirty; warn on navigate-away |
| **Kbd** | Shortcut hints in palette and tooltips | |

Not recommended:
- charts beyond tiny inline bars and sparklines (no charting library)
- a rich-text editor
- toast stacks with undo (the server has no undo except Trash restore, which already exists)

---

## 6. Prioritised implementation plan

Principles:
- No UI framework.
- Keep the existing a11y wins (labels, `aria-current`, focus on navigation, axe in both themes).
- Split `styles.css` into `tokens.css`, `base.css`, `layout.css` and `components.css` (all imported from `main.tsx`; Vite bundles them into one file, CSP-safe).

**Dependencies**
- **No new runtime dependencies are required.**
- Optional, worth it: `lucide-react` (ISC, tree-shaken) if vendoring ~35 SVGs feels like churn.
- Fonts: vendor Inter and JetBrains Mono woff2 subsets into `web/src/assets/fonts/` with their OFL licence files, or use `@fontsource-variable/inter` and `@fontsource-variable/jetbrains-mono` as *build-time* packages (they ship only CSS and woff2).
- Avoid Tailwind, MUI, Radix and headless-UI kits. The needed patterns are few and native `<dialog>` and `popover` cover the hard parts.

### Phase 0: Foundations (tokens and theme)
| # | PR | Effort | Files |
|---|---|---|---|
| 0.1 | Token layer: new palette, `light-dark()`, spacing/radius/type/motion tokens; remove the duplicated dark blocks; keep current class names working | M | `src/styles.css` → `src/styles/tokens.css`, `base.css`; `main.tsx` imports |
| 0.2 | No-flash theme bootstrap; `useTheme` hook with `storage` sync; theme-color metas; `.theme-switching` | S | `public/theme-init.js` (new), `index.html`, `src/theme.ts`, `src/main.tsx`, `src/App.tsx` |
| 0.3 | Fonts and type scale; table base 14px; label weights | S | `src/assets/fonts/*`, `tokens.css`, `base.css` |
| 0.4 | `Icon` component with the vendored Lucide subset; new favicon/logo mark | S | `src/icons.tsx` (new), `public/favicon.svg` |
| 0.5 | e2e: add the forced `data-theme` opposite-OS axe pass; add Playwright screenshot baselines for 6 key pages × 2 themes | S | `e2e/portal.spec.ts`, `e2e/helpers.ts` |

### Phase 1: Shell
| # | PR | Effort | Files |
|---|---|---|---|
| 1.1 | Sidebar with grouped nav, active styles, collapse to rail (persisted) | M | `src/App.tsx` (split `Layout` into `src/shell/Sidebar.tsx`, `TopBar.tsx`), `styles/layout.css` |
| 1.2 | TopBar: breadcrumbs slot, global search field (`/`), theme menu, user menu (Account, API keys, Theme, Density, Sign out) | M | `src/shell/TopBar.tsx`, `UserMenu.tsx`, `components.tsx` (Menu) |
| 1.3 | Mobile drawer on `<dialog>`; update the phone-layout e2e test | S | `src/shell/*`, `e2e/portal.spec.ts` |
| 1.4 | `PageHeader` replacing `Page` (title, meta, actions, tabs) and adopted on all pages | M | `components.tsx`, `pages/*.tsx` (mechanical) |

### Phase 2: Core components
| # | PR | Effort | Files |
|---|---|---|---|
| 2.1 | Button variants, sizes, `IconButton`, loading state | S | `components.tsx`, `styles/components.css` |
| 2.2 | Badge tones, KindChip, FormatChip, SeverityChip, StatusDot; replace ad-hoc badge uses (admin → accent) | S | `components.tsx`, `pages/Repositories.tsx`, `Repository.tsx`, `Users.tsx`, `System.tsx`, `Security.tsx`, `RepoSecurity.tsx`, `Artifact.tsx` |
| 2.3 | CodeBlock and CopyButton with the http fallback; adopt in Set me up | S | `components.tsx`, `pages/SetMeUp.tsx` (also fix the raw `<a>` → `Link`) |
| 2.4 | EmptyState and Skeleton; `Await` renders skeletons (keep a hidden "Loading…" for tests) | M | `components.tsx`, all pages using `Empty`/`Await` |
| 2.5 | ConfirmDialog replacing `confirmed()`; type-to-confirm for repository delete and trash purge | M | `components.tsx`, `pages/Users.tsx`, `Tokens.tsx`, `Trash.tsx`, `Security.tsx`, `RepositoryForm.tsx` |
| 2.6 | Toast region and `useToast`; use it for save, copy and revoke success | S | `src/toast.tsx` (new), `App.tsx`, pages with success notices |
| 2.7 | Timestamp and preferences (relative/absolute, UTC/local) | S | `src/format.ts`, `components.tsx`, `pages/Account.tsx` |

### Phase 3: Tables
| # | PR | Effort | Files |
|---|---|---|---|
| 3.1 | DataTable styles (dense rows, sticky header, hover, link style in tables, header typography) applied via the existing `Table` | S | `components.tsx`, `styles/components.css` |
| 3.2 | Sorting (`aria-sort`), column hiding, "N items" footer, row click | M | `components.tsx`, `pages/Repositories.tsx`, `Browse.tsx`, `Search.tsx`, `Users.tsx`, `Groups.tsx`, `System.tsx` |

### Phase 4: Screens, by impact
| # | PR | Effort | Files |
|---|---|---|---|
| 4.1 | Home → Overview dashboard (stat tiles, recent repos, activity or keys) | M | `pages/Home.tsx`, `components.tsx` (StatTile) |
| 4.2 | Repositories list (toolbar, chips, columns, row menu) | M | `pages/Repositories.tsx` |
| 4.3 | Repository header and Browse (URL copy, upstream/members, path bar, icons) | M | `pages/Repository.tsx`, `pages/Browse.tsx` |
| 4.4 | Artifact detail (header, split download, KeyValue with copy, security panel, tabs) | M | `pages/Artifact.tsx` |
| 4.5 | API keys (tabs, create dialog, one-time reveal, expiry badges) | M | `pages/Tokens.tsx`, `ExpiryBanner.tsx` (shared tone logic) |
| 4.6 | Security overview cards, DB health, positive empty state on Blocked | M | `pages/Security.tsx` |
| 4.7 | Audit log (one-line rows, chips, collapsible details, toolbar) | M | `pages/System.tsx` (consider splitting into `pages/system/*.tsx`) |
| 4.8 | Jobs and Storage and Nodes polish (state strip, duration, meters, cluster summary) | M | `pages/System.tsx` |
| 4.9 | Users / Groups / Permissions: drawers, chips, grants rendering; permissions matrix | L | `pages/Users.tsx`, `Groups.tsx`, `Permissions.tsx` |
| 4.10 | Settings and Create repository: two-column sections, sticky save bar, read-only facts, size input, severity chips; format picker and kind cards on create | L | `pages/RepositoryForm.tsx`, `components.tsx` (SegmentedControl, ToggleChips, SizeInput, TokenInput) |
| 4.11 | Cleanup: rule summaries, reorder controls, action placement, preview and history tables | M | `pages/Cleanup.tsx` (and `Cleanup.test.tsx`) |
| 4.12 | Upload drop zone, destination preview, per-file list | M | `pages/Upload.tsx`, `src/uploads.ts` (unchanged logic) |
| 4.13 | Sign-in card and SSO-first layout | S | `pages/Login.tsx`, `Login.test.tsx` |
| 4.14 | Account profile and Preferences | S | `pages/Account.tsx` |

### Phase 5: Power features and polish
| # | PR | Effort | Files |
|---|---|---|---|
| 5.1 | Command palette (`⌘K`) with routes, repositories and actions | M | `src/shell/CommandPalette.tsx` (new), `App.tsx` |
| 5.2 | Density toggle (comfortable/compact), coarse-pointer sizing | S | `tokens.css`, `UserMenu.tsx`, `theme-init.js` |
| 5.3 | Motion pass (reduced-motion audit, tab indicator, dialog transitions) | S | `styles/components.css` |
| 5.4 | Update `docs/portal.md` (theme menu, shortcuts, preferences) and the screenshots | S | `docs/portal.md` |

**Suggested order for a first visible win (about 6 small PRs):** 0.1 → 0.2 → 0.4 → 1.1/1.2 → 2.2 → 3.1. This changes every screen at once (palette, dark mode without flash, shell, chips, table density) without touching page logic. After that, the screen PRs can land independently.

**Risks and notes**
- `light-dark()` needs 2024-era browsers. If older ones must be supported, use the generated-selector fallback in §3.
- Changing "Loading…", nav structure and button names affects `e2e/portal.spec.ts` selectors. Update them in the same PRs.
- The CSP stays unchanged: no inline scripts or styles are needed. The bootstrap is an external file, React inline styles are set through the DOM, and fonts are self-hosted.
- Keep `axe` green in both themes for every PR. Two colours, `--text-faint` on `--surface-3` and light accent text on `--surface-3`, are the only near-misses and are excluded by rule above.
