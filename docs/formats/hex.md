---
title: "Elixir and Erlang Hex repository and proxy"
description: "Host Elixir and Erlang packages and proxy hex.pm with Stashyard: mix and rebar3 over the Hex protocol, a signed registry, local, remote and virtual repos."
---
# Hex (Elixir and Erlang)

A Hex repository serves the Hex repository protocol (`/names`, `/versions`, `/packages/<name>`,
`/tarballs/<name>-<version>.tar`), so `mix` and `rebar3` fetch packages from it, and the part of the Hex API that
`mix hex.publish` uses, so packages are published to it. It is tested with Hex 2.8 on Elixir 1.14 and with
rebar3 3.19.

Each repository is at `/hex/<repository>/`. The portal's **Set me up** shows the commands for a repository.

| Kind | Behaviour |
| --- | --- |
| local | Packages you publish with `mix hex.publish`. Stashyard builds the registry resources and signs them with the repository's own key. |
| remote | A cache of hex.pm (or another Hex repository). The upstream's signed registry resources are served as they are, so clients check them with the upstream's key. They are cached for `remote.metadataTTL` (default 10 minutes); a tarball is fetched once and kept, checked against the checksum the registry gives. |
| virtual | A package's releases from all members, local members first. A package that a local member has is served from local members only (see below). Stashyard signs the merged resources with the virtual repository's own key, so it uses only remote members whose upstream key it trusts (see below). Publishes go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"hex-local","format":"hex","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"hexpm-remote","format":"hex","kind":"remote",
  "remote":{"url":"https://repo.hex.pm"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"hexes","format":"hex","kind":"virtual",
  "virtual":{"members":["hex-local","hexpm-remote"],"defaultDeploy":"hex-local"}}'
```

`remote.include` and `remote.exclude` match `<name>/` (`phoenix*/`).

## Trusting the repository's key

Hex clients check the signature on every registry resource. A local or virtual repository signs with a 3072-bit RSA
key of its own, made the first time it is needed and stored sealed with the server's secrets key (`secrets.key` /
`STASHYARD_SECRETS_KEY`), so every node signs with the same key. Serving a local or virtual repository's registry
needs a secrets key. Its public key is at `/hex/<repository>/public_key`. Give it to the client when you add the repository:

```sh
curl -fsSL -H "Authorization: Bearer $API_KEY" -o hexes.pem https://registry.example.org/hex/hexes/public_key
mix hex.repo add hexes https://registry.example.org/hex/hexes --public-key hexes.pem --auth-key $API_KEY
```

The resources name the repository they belong to, and the client checks that name too: a local or virtual
repository's resources name the repository itself (`hexes` above), so add it under that name. Then depend on its
packages with `repo:`:

```elixir
defp deps do
  [{:my_package, "~> 1.0", repo: "hexes"}]
end
```

For rebar3, add the repository to `~/.config/rebar3/rebar.config` with the key's PEM text:

```erlang
{hex, [{repos, [#{name => <<"hexes">>,
                  repo_url => <<"https://registry.example.org/hex/hexes">>,
                  repo_public_key => <<"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n">>,
                  repo_key => <<"<your API key>">>}]}]}.
```

rebar3 looks a dependency up in the repositories of `repos` in order, then in hex.pm, so `{deps, [{my_package,
"1.0.0"}]}` finds it in the repository.

A replica never makes a key of its own: it signs with the key its home repository's replication brings, under the
home repository's name, so clients keep one name and one key for both.

## Using a remote as the hex.pm mirror

A remote serves hex.pm's own signed resources, which name the repository `hexpm`, so clients keep hex.pm's public
key. Point them at the remote as the mirror. If anyone may read the remote:

```sh
export HEX_MIRROR=https://registry.example.org/hex/hexpm-remote
mix deps.get
```

If the remote needs credentials, as it does unless it allows anonymous reads, use Hex 2.8 or later with
`HEX_TRUSTED_MIRROR`, not `HEX_MIRROR`:

```sh
export HEX_TRUSTED_MIRROR=https://registry.example.org/hex/hexpm-remote
mix hex.repo set hexpm --auth-key $API_KEY --no-oauth-exchange
mix deps.get
```

Hex treats a `HEX_MIRROR` mirror as untrusted and sends it no credentials, not even the key set with `--auth-key`,
so every request to it is anonymous and a remote that needs credentials refuses it (`No package with name ...`).
`HEX_TRUSTED_MIRROR` tells Hex the mirror may have the key. `--no-oauth-exchange` makes Hex send the key itself:
by default Hex first exchanges the hexpm repository's key for an OAuth token at hex.pm's API (`HEX_API_URL`), which
would send your Stashyard key to hex.pm and fail.

Or, in mix only, `mix hex.repo set hexpm --url https://registry.example.org/hex/hexpm-remote --auth-key $API_KEY
--no-oauth-exchange` (Hex trusts a URL set this way).

For rebar3, set `repo_url` of the `hexpm` repository, or `HEX_CDN`. A remote also serves the upstream's key lists
(`/keys/intermediate`, `/keys/signing`) and its `x-hex-freshness` header, which Hex 2.8 and later check. Clients
fetch the key lists without credentials, so a remote serves them to anyone, without a read permission. They hold only
public keys, signed with the upstream's root keys, which the client checks; the remote fetches them from the upstream
without its credentials. If the upstream refuses them without credentials, a caller that may read the remote gets them
fetched with the remote's credentials (kept apart, and served to no one else). A failed key-list fetch is not tried
again for 30 seconds on that node. Local and virtual repositories have no key lists (404, or 401 without credentials).

Dependencies that a package declares from the `hexpm` repository are resolved by the client against `hexpm`, which
is hex.pm or the mirror, not the virtual repository. Set `HEX_MIRROR` (or `HEX_TRUSTED_MIRROR`, as above) to the
remote too, so those come through Stashyard as well.

### The upstream's key

A remote checks its upstream's resources with the upstream key it trusts: their signature, and that each names the
repository the key is trusted for and, for a package, the package asked for, so that a resource the same key signed
for another repository (one of hex.pm's organizations, say) or another package is not served in its place. A remote
of `https://repo.hex.pm` trusts hex.pm's key, which Stashyard has built in (the key hex.pm publishes at
`https://repo.hex.pm/public_key`), for the repository `hexpm`. For any other upstream, set the key with a manage
permission on the repository:

```sh
curl -H "Authorization: Bearer $TOKEN" -X PUT --data-binary @upstream.pem \
  "https://registry.example.org/hex/hex-remote/public_key?repository=hexpm"
```

`repository` is the name the upstream's resources carry. Without it, it is the last part of an upstream URL of
another Stashyard (`https://registry.example.org/hex/corp` gives `corp`), or else `hexpm`, the name a mirror of
hex.pm keeps. A key set this way replaces the built-in one. A resource that does not verify, or names another
repository or package, is refused with `502`, from the upstream and from the cache. `DELETE` on the same path
removes the key.

A remote without a trusted key passes its upstream's resources on for the client to check, as the client would
check the upstream's own. A virtual repository, which signs what it serves with its own key, uses no such remote: its
requests that need that member are refused with `502`, saying that a remote member has no trusted upstream key. Set
the key on the remote, or take it out of the virtual repository.

A remote's `/names` and `/versions` list every package, so they are served only to callers who may read the whole
repository. Callers with path-limited permissions read packages through a virtual repository, whose listings hold
only what they may read.

## Publish

```sh
export HEX_API_URL=https://registry.example.org/hex/hex-local/api
export HEX_API_KEY=<your API key>
mix hex.publish package --yes
```

The tarball's
`metadata.config` gives the package's name, version, app, description, licenses, links and requirements; the
tarball's `CHECKSUM` must match its contents. A release is immutable unless `local.allowOverwrite`: publishing the
same tarball again succeeds, another is refused with `409`, and `mix hex.publish --replace` replaces it when
overwrites are allowed. Documentation (`mix hex.publish docs`) is not stored: publish with `package`.

```sh
mix hex.retire my_package 1.0.0 security --message "use 1.0.1"   # marks a release retired
mix hex.retire my_package 1.0.0 --unretire
mix hex.publish --revert 1.0.0                                    # deletes the release
```

Retiring, unretiring and reverting change what is published, so they need a delete permission (as yanking a crate
or deprecating an npm version does); publishing needs a deploy permission. `mix hex.info my_package` shows a
package's releases and the dependency line to use; its description, licenses and links come from local repositories
only, so a remote's tarball is not downloaded just for them.

## Mixing local and remote repositories

When a virtual repository has a local member that has a package, the remote members' releases of it are never
offered, and their tarballs are not fetched. This holds whatever the caller may read, and through nested virtual
repositories. It stops an upstream from serving its own `my_package` in the place of yours (dependency confusion).

## Vulnerabilities

Releases are checked against OSV's `Hex` ecosystem. A blocked release is refused when its tarball is downloaded; it
is still listed, so the client's error names it.

## Storage layout

```
<name>/<name>-<version>.tar     a release's tarball (published, or a remote's cached copy)
_hex/key                        the repository's signing key, sealed
_hex/trusted.pem                a remote's trusted upstream key
_hex/remote/...                 a remote's cached registry resources and key lists
```

A tarball's package URL is `pkg:hex/<name>@<version>`. Cleanup rules never delete the signing key, the trusted key
or a remote's cached resources, and `keepLatest` keeps a package's newest releases.

## Compatibility notes

- Organizations (`/repos/<organization>/...` on hex.pm) are not served as such: each Stashyard repository is one
  Hex repository. Publish paths under `/api/repos/<organization>/` are accepted and go to the repository.
- Owners, users, keys and documentation in the Hex API are not served: authentication is Stashyard's API keys and
  permissions.
