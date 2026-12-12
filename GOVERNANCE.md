# Governance

Stashyard is an Apache-2.0 project with no paid tier and no features held back (requirements §1). This document
says how decisions are made.

## Roles

- **Contributors** open issues, review and send pull requests. Anyone can be one; the
  [code of conduct](CODE_OF_CONDUCT.md) applies to everyone.
- **Maintainers** review and merge pull requests, triage issues, cut releases and handle security reports
  ([SECURITY.md](SECURITY.md)). [`.github/CODEOWNERS`](.github/CODEOWNERS) lists them, so GitHub asks them to
  review every pull request. It names the founding maintainer, @lilayam, until a maintainers team exists; it then
  names that team.

## Decisions

- Day-to-day changes are decided in pull requests: one maintainer's approval and every required CI check green.
  A maintainer does not approve their own pull request.
- Scope is set by [docs/requirements.md](docs/requirements.md). Changing it, and architectural decisions, need an
  ADR in [docs/adr](docs/adr/README.md), open for comment for at least a week, accepted by lazy consensus among
  the maintainers; if consensus fails, a simple majority of the maintainers decides.
- The license (Apache-2.0) and the "everything open" principle do not change.

## Becoming a maintainer

A contributor with a record of good reviews and pull requests over a few months can be nominated by a maintainer
in an issue, and joins the maintainers team; the nomination is accepted with no objection from the other
maintainers within a week. Maintainers who are inactive for six months move to emeritus status and can return by
asking.

## Releases

Releases follow semantic versioning. A maintainer either pushes a tag `vX.Y.Z` on a `main` commit, or starts the
Release workflow from the Actions tab (Run workflow, on `main`) with the version and the commit; the workflow checks
that the commit is on `main` and creates the tag. `.github/workflows/release.yml` then builds, signs and publishes
the release, with a changelog from the conventional commit subjects.
