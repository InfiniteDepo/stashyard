---
title: "Web portal"
description: "The Stashyard web portal at /ui/: browse repositories and artifacts, copy Set me up snippets, review scans and exceptions, and manage users, keys and settings."
---
# Web portal

The portal is served by every node at `/ui/`; `/` redirects there. It is built into the binary, so there is nothing
to deploy separately. It uses only the [REST API](api.md), with the same permissions as any other
client: a page or button you lack the permission for is hidden or refused by the server.

## Signing in

The sign-in page lists the enabled methods: a local username and password, and a button for each OIDC and SAML
provider (see [configuration](configuration.md)). A sign-in creates a session cookie; every request that changes
something also sends the header `X-Stashyard-Request: 1`, which a cross-site page cannot set.

Any portal page asks a signed-out visitor to sign in, then shows that page. `/ui/login` is the sign-in page
itself: after signing in, or straight away when already signed in, it goes to the portal path in its `next`
parameter (`/ui/login?next=/repositories/libs`), or to the home page. `next` must be a path in the portal on the
same server; an address on another site (`https://…`, `//host`) is ignored and the home page shown instead.

## Pages

| Page | What it does | Who sees it |
| --- | --- | --- |
| Home | Repositories you can read, and search | everyone |
| Search | Artifacts whose path or package URL contains the text, or that have a property, across the repositories you can read | everyone |
| Repositories | List, create, edit and delete repositories, including their vulnerability policy and [overwrite rules](how-to/overwrite-rules.md) | list: everyone; changes: admins |
| Repository → Browse | Folders and files, with size, count and last change | readers |
| Repository → Set me up | Copy-paste snippets for the repository's clients, with the server's public URL | readers |
| Repository → Upload | Upload files, with a progress bar per file, the way the format takes them (below) | writers of local repositories |
| Repository → Security | Vulnerability findings, blocked downloads and the SBOM | readers |
| Repository → Cleanup | Edit the rules, preview what they would delete, run them now | repository managers |
| Repository → Trash | Deleted artifacts; restore or purge | repository managers |
| Repository → Webhooks | The repository's [webhooks](how-to/webhooks.md) with their last delivery; add, edit, pause and delete them; each one's delivery log, with redelivery | repository managers |
| Artifact | Metadata, size, downloads, uploader, package URL, licenses, [properties](properties.md), findings, SBOM of the version and of the package, legal hold, download link | readers; editing properties needs `annotate` |
| Users, Groups, Permissions | Manage local users, groups, [service accounts](how-to/service-accounts.md) and permission targets | admins |
| CI trust | [Keyless CI](configuration.md#keyless-ci) trust rules: list, add, edit and delete them, with the service account and key scope each grants | admins |
| SCIM | [SCIM provisioning](how-to/scim.md) tokens: list them with their last use, create one for an OIDC or SAML provider (its secret is shown once), rotate and delete them | admins |
| Security | Blocked downloads per day over the last 7, 30 or 90 days (a chart, with the same numbers in a table; admins), advisory database status and refresh, the server-wide policy, exception requests (submit; approve or reject), exceptions | everyone signed in; deciding and granting need `scan-exception` |
| Security → Blocked downloads | Every blocked or reported download, server-wide | admins (readers see their repository's on its Security tab) |
| System | Nodes and heartbeats, storage use, background jobs, cleanup across repositories, API key policy, global webhooks, cross-site [replication](replication.md), audit log | admins |
| Account | Your details and groups; change your password (local accounts) | everyone signed in |
| API keys | Create, rotate and revoke your own keys, and the keys of the [service accounts](how-to/service-accounts.md) your groups own (`?serviceAccount=<name>`) | everyone signed in |

From 30 days before one of your API keys expires, a banner on every page names it and links to the API keys page
(it turns red in the last 7 days). With email configured you also get reminders by email
([configuration](configuration.md#users-api-keys-and-permissions)). With LDAP configured, the sign-in form accepts
directory accounts too.

## Uploads

The Upload tab sends files the way each format stores them, and checks the file type before sending. Each format
describes its own upload plan to the portal (`GET /api/v1/formats/{name}`):

| Formats | How | What you fill in |
| --- | --- | --- |
| generic | `PUT` to the path | an optional folder |
| maven | `PUT` to the path | the group, artifact and version as a folder (`org/example/lib/1.0.0`); upload the POM too |
| apk, apt | `PUT` to the branch and repository, or distribution and component | `v3.20/main`, `stable/main` |
| rpm | `PUT` to a directory; the file is named from its header | an optional folder (`el9/x86_64`) |
| conda, cran, composer | `PUT`; the package names its own place | nothing (cran takes source packages) |
| helm, rubygems, puppet, chef, bazel | `POST` to the publish API (`api/charts`, `api/v1/gems`, `v3/releases`, `api/v1/cookbooks`, `api/modules`) | nothing: the chart, gem, module or cookbook names itself |

The other formats are published with their own client, because a correct package needs metadata the client sends
with the file: npm (`npm publish`), docker (`docker push`), pypi (`twine upload`), nuget (`dotnet nuget push`),
cargo, go, terraform, conan, pub, swift, vagrant, huggingface, hex, ansible, gitlfs and cocoapods. Their Upload tab says
which tool to use and links to Set me up.

The Theme button in the menu switches between the system setting, light and dark; the choice is kept in the browser.

## Set me up

The Set me up page gives each client's configuration for the repository, with the address the portal was opened at
(open the portal at the public URL, so the snippets carry it). Where a snippet asks for `$USER` and `$API_KEY`, use
your user name and an [API key](#pages); in a shell, export them first. On a server reached over plain http, the
NuGet and Composer snippets add the setting each client needs to accept http. SwiftPM and Terraform reach registries
over https only.

Each format makes its own snippets; the page reads them from the API
(`GET /api/v1/repositories/{name}/snippets?origin=<address>`), so scripts can fetch them too. Every snippet, for every
format, is run as the page shows it with the real clients by `test/clients/snippets.sh` (in CI, and in
`make test-registry`).

## Accessibility and devices

The portal targets WCAG 2.1 AA: every page has one main heading, a skip link and labelled controls, focus moves to
the page content after navigation, and status changes are announced. Colours meet AA contrast in both themes. On
narrow screens (under 768 pixels) the menu folds behind a Menu button and tables scroll sideways; the navigation
wraps rather than being cut off, also with larger text. The browser tests run
[axe](https://github.com/dequelabs/axe-core) against the main pages in both themes.

Forms check what you enter when you submit them. A missing or invalid field is marked and its problem is shown under
it and in a list at the top of the form, and the first such field gets focus; nothing is sent until they are fixed.
If the server refuses a change, its message shows next to the field it is about, or next to the button you pressed.
While a change is being saved the button says so and cannot be pressed again.

## Security headers

Portal responses carry a strict Content-Security-Policy (only the portal's own scripts, styles and API), deny
framing, and set `nosniff`. Hashed assets are cached for a year; `index.html` is never cached, so a new release is
picked up on the next page load.

## Development

```sh
make run      # a node on :8080 (or the compose stack)
make dev      # a node on :8080, rebuilt and restarted when Go code changes, and the Vite dev server on :5173
make dev-web  # the Vite dev server only, proxying the API to a node on :8080 (STASHYARD_URL to change)
make web-check   # tsc, ESLint, Prettier and Vitest
make e2e      # Playwright against the compose stack with Keycloak (OIDC and SAML); make e2e-down afterwards
```

`make build` builds the portal and then the binary. A binary built with plain `go build` shows a page saying the
portal was not built. Browser-test screenshots and traces of failed tests are kept in `web/test-results`; open a
trace with `npx playwright show-trace`.
