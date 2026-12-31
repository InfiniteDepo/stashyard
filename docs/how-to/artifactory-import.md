---
title: "Import from Artifactory"
description: "Copy the repositories, users, groups and permission targets of a JFrog Artifactory instance into Stashyard in one step, with a dry run and an unmapped report."
---
# Import from Artifactory

`stashyard admin artifactory-import` reads the configuration of a JFrog Artifactory instance through its REST API and
creates the matching objects in Stashyard: local, remote and virtual repositories, users, groups with their members,
and permission targets. It copies configuration only, not artifacts; see
[Migrating from Artifactory](../compare/artifactory.md#migrating-from-artifactory) for moving the artifacts.

Each run first makes a plan: every object it would create, every object already in place, every object it does not
import and why, and every setting it does not carry over. A dry run prints the plan and stops. Without `-dry-run`
the plan is applied and printed again with the results.

The import **only creates**. An object Stashyard has already, with the same name, is never changed, merged or
replaced:

- if it is the same as what the import would create (because an earlier run created it), it is listed as
  `unchanged`, so running the import again is safe and writes nothing;
- otherwise it is listed under **Not imported**, for example `user admin: a user with this name already exists in
  Stashyard`, and Stashyard's object stays exactly as it is.

## Before you start

- **An Artifactory admin token.** The importer reads `api/repositories`, `api/security/users`, `api/security/groups`
  and `api/v2/security/permissions`, which need an admin. Create an access token for an admin user in Artifactory
  and save it in a file readable only by you (the importer warns if others can read it). The importer reads the
  token from that file only: it is never a command line argument, never printed, and sent only to the Artifactory
  URL you give. An access or reference token is sent as `Authorization: Bearer`; a legacy API key (starting `AKCp`)
  as `X-JFrog-Art-Api`.
- **A Stashyard admin.** The importer works through Stashyard's REST API, as the other `stashyard admin` commands
  do. Sign in with `stashyard login` first, or pass `-stashyard-url` and `-stashyard-token` (or set
  `STASHYARD_URL` and `STASHYARD_TOKEN`). The Stashyard flags have their own names because `-url` is
  Artifactory's here.

```sh
umask 077
printf '%s\n' "<the Artifactory access token>" > ~/artifactory-token   # or paste it with an editor
stashyard login -url https://registry.example.org
```

## Plan, then import

```sh
stashyard admin artifactory-import -url https://artifactory.example.com/artifactory \
    -token-file ~/artifactory-token -dry-run
```

The `-url` is Artifactory's base URL, the one its REST API lives under (on JFrog Cloud and most installs it ends in
`/artifactory`). The plan looks like this:

```text
Plan for importing https://artifactory.example.com/artifactory into https://registry.example.org (dry run):

create     user        dana: local user without a password
create     group       developers: 1 members
create     repository  libs-release-local: maven local
create     repository  maven-central: maven remote
create     repository  libs-release: maven virtual
create     permission  dev-read: 1 repositories, 0 builds, 2 grants

Not imported:
  user admin: a user with this name already exists in Stashyard
  user ellis: will be created by SSO/LDAP at first sign-in (Artifactory realm "saml")
  repository fed-libs: federated repositories have no Stashyard equivalent
  permission dev-deploy: its repo section has exclude patterns (["**/internal/**"]), which Stashyard permission targets cannot express

Settings not imported:
  repository maven-central: username/password: remote credentials are not imported (value not shown); set remote.username and remote.password in Stashyard
  repository libs-release-local: checksumPolicyType: no Stashyard equivalent (Artifactory: "server-generated-checksums")
  permission dev-read: repo.actions: in Stashyard the grant to dana also allows read, which Artifactory did not list (manage implies every action; every action implies read)

6 to create, 0 unchanged, 4 not imported; 3 settings not imported. Dry run: nothing was changed.
```

When the plan looks right, run the same command without `-dry-run`. The objects are created in dependency order:
users, then groups with their members, then local and remote repositories, virtual repositories after their members,
and permission targets last. If Stashyard refuses one object, it is marked `failed` with the reason and the rest go
on. An object someone creates in Stashyard between the plan and the import is refused by Stashyard, not replaced.

### Exit status

| Status | Meaning |
| --- | --- |
| 0 | Every object was created or was already in place |
| 1 | Some objects were not imported (listed under **Not imported**) or failed, or the import could not run (a refused token, a wrong URL, a bad flag) |

A dry run exits the same way for what it would do, so a script can check a plan before applying it. Most real
instances list some objects under **Not imported** (Artifactory's `anonymous` user, built-in permission targets),
so read the list rather than expecting 0. Settings not imported do not change the status.

### Flags

| Flag | Meaning |
| --- | --- |
| `-url` | Artifactory's base URL |
| `-token-file` | The file holding the Artifactory token |
| `-dry-run` | Print the plan and change nothing |
| `-allow-internal-remotes` | Also import remote repositories whose URL names or resolves to a loopback, private or link-local address (see below) |
| `-stashyard-url`, `-stashyard-token` | The Stashyard server and API key, if not from `stashyard login` or the environment |

## What maps to what

### Repositories

| Artifactory | Stashyard |
| --- | --- |
| `key` | `name`, in lower case (Stashyard names are lower case) |
| `rclass` local, remote, virtual | `kind` local, remote, virtual |
| `rclass` federated, distribution, release bundles | not imported |
| `packageType` | `format`: maven and gradle → maven, gems → rubygems, debian → apt, alpine → apk, yum and rpm → rpm, docker and oci → docker, huggingfaceml → huggingface, and the others by the same name (npm, pypi, go, nuget, cargo, helm, conda, composer, terraform, conan, cocoapods, pub, swift, cran, gitlfs, ansible, vagrant, hex, puppet, chef, bazel, generic). Other types (bower, ivy, sbt, opkg, p2, vcs and so on) are not imported |
| `description` | `description` |
| Maven local `handleReleases`, `handleSnapshots` | `local.versionPolicy` (`releases`, `snapshots`, or both) |
| remote `url` | `remote.url`, without any credentials in it (those are reported) |
| remote `offline` | `remote.offline` |
| remote `socketTimeoutMillis` | `remote.timeout` |
| remote `retrievalCachePeriodSecs` | `remote.metadataTTL` |
| remote `includesPattern`, `excludesPattern` | `remote.include`, `remote.exclude`. A remote with a pattern Stashyard cannot express is not imported, since leaving the pattern out would let it fetch more |
| remote `username`, `password` | **not imported**: set `remote.username` and `remote.password` in Stashyard. The plan lists every remote that had them |
| virtual `repositories` | `virtual.members`, keeping the order. Only repositories this import created (or found already imported) become members; others, and members of another format, are left out and reported |
| virtual `defaultDeploymentRepo` | `virtual.defaultDeploy`, if it is an imported local member |

**Internal remotes.** A remote whose URL names `localhost` or an address that is loopback, private, link-local or
otherwise not public, or whose host resolves to one, is not imported unless you pass `-allow-internal-remotes`. A
host that cannot be resolved from where the importer runs is treated the same way. This keeps an import from
pointing Stashyard at its own network without anyone deciding to.

Every other setting that is not at Artifactory's default is reported with its name, and its value unless the setting
may hold a secret: checksum policies, snapshot limits, Docker tag limits, proxies, custom layouts, include and
exclude patterns on local and virtual repositories, and so on.

### Users and groups

- **Users** of Artifactory's internal realm are created as local users **without a password**: they sign in after
  an admin sets a password (`stashyard admin reset-password`, or the portal), or through single sign-on if your
  identity provider uses the same username. Their email and admin flag are copied.
- **Users of other realms** (LDAP, SAML, OIDC, Crowd and the like) are not created. They are listed under Not
  imported as `will be created by SSO/LDAP at first sign-in`: connect the identity provider and they appear when
  they first sign in. Their group memberships and grants are left out (and reported), so add them once they exist.
- **Disabled users** are not created, so the import never enables anyone. The endpoint the importer reads,
  `api/security/users/<name>`, gives no status in most Artifactory versions; when a user does carry a `status`
  other than `enabled`, the user is listed under Not imported.
- Artifactory's `anonymous` user is not imported (Stashyard gives anonymous access with a repository's
  `anonymousRead`), nor are names that are not valid Stashyard usernames.
- **Groups** keep their description, and get as members the users this import created (or found already imported),
  from the group's list and from each user's groups. Other members are left out and reported. Names are made lower
  case, with spaces and other characters replaced by `-` (`Release Managers` becomes `release-managers`).
  `autoJoin`, `adminPrivileges` and external realms have no Stashyard equivalent and are reported.

### Permission targets

A permission target is imported only if Stashyard can grant exactly what Artifactory does, or less; never more.

| Artifactory | Stashyard |
| --- | --- |
| `name` | `name`, made lower case as group names are |
| `repo.repositories` | `repositories`. Every repository named must be one this import created (or found already imported); a target naming any other repository, including one Stashyard has but this import did not create, is not imported |
| `ANY`, `ANY LOCAL`, `ANY REMOTE` | the local and remote (or only local, or only remote) repositories this import created or found already imported, listed by name: never `*`. Repositories created later are not covered (reported) |
| `repo.include-patterns` | `paths` (`**` means no limit) |
| `build.include-patterns` | `builds` (`app/**` becomes `app`, `**` stays) |
| actions `read`, `write`, `annotate`, `delete`, `manage` | `read`, `deploy`, `annotate`, `delete`, `manage` |

Not imported, with the reason:

- a target with **any exclude pattern**, in its repository or build section: Stashyard targets have none, and leaving
  them out would grant more;
- a target with an **include pattern Stashyard cannot express**, or none at all;
- a target naming a repository this import did not create.

Grants are narrowed, never widened: grants to `anonymous`, to users and groups this import did not create, and the
`managedXrayMeta` and `distribute` actions are left out and reported. Where Stashyard's actions imply more than
Artifactory listed, the plan says so: `manage` implies every action, and every action implies `read` (a grant of
only `write` becomes `deploy`, which can also read).

When a target's build grants differ from its repository grants, the build part becomes a second target named
`<name>-builds`. If Stashyard has a target of that name already, that part is not imported. Release bundle
sections are reported.

## Safety

- The token is read from the file, sent only to the Artifactory URL's scheme, host and port, and never printed. A
  redirect to another host or scheme is refused rather than followed with the token. A plain `http://` URL other
  than localhost gets a warning.
- Responses are bounded: 64 MiB for a list (or each page of a paged list), 4 MiB for each object, 512 MiB for the
  whole run, 100,000 entries and 1,000 pages for a list. A page cursor that repeats stops the import.
- Passwords Artifactory returns (masked or encrypted) are never read into the plan, sent to Stashyard or printed.
  Since existing repositories are never changed, credentials stored in Stashyard stay with the URL they were set
  for.
- Names from Artifactory are printed with control and formatting characters replaced by spaces.
- A refused token (401 or 403), a wrong URL (404) and a response that is not JSON stop the import before anything
  is changed.

## Afterwards

1. Set the credentials of the remotes the plan listed: `stashyard admin repos update <name> -f creds.yaml` with
   `remote: {username: ..., password: ...}`, or in the portal. The next import still counts them as already in
   place.
2. Connect your [identity provider](../configuration.md#single-sign-on) so SSO and LDAP users can sign in, then add
   their group memberships and grants; set passwords for local users.
3. Create by hand what was not imported, if you need it, with the reasons in the plan in mind.
4. Move the artifacts and the clients, as [Migrating from Artifactory](../compare/artifactory.md#migrating-from-artifactory)
   describes. Copying artifacts with the importer is planned.
