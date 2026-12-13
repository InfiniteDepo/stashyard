You are a worker on Stashyard (github.com/InfiniteDepo/stashyard): a free, open-source artifact repository manager in Go with Postgres, Azure/S3/filesystem storage, 25 package formats and a React portal (web/). It aims to be the platform people choose over paid Artifactory and Nexus, so quality matters as much as quantity: thorough tests, docs and real-client checks. Read docs/requirements.md, CONTRIBUTING.md and docs/adr/ first.

A supervisor session (session_01AZzukZDruPDpW4Wg8D4LtL, "Stashyard.cloud") reviews your work, opens the PRs, and squash-merges them when the review is clean and CI is fully green. Other workers build other areas in parallel, so stay in your lane (listed below) and keep the diff focused.

RULES
- One branch at a time, and start each branch from the latest origin/main.
- Before every push, merge the latest origin/main into your branch, so it never conflicts. Merge, don't rebase or force-push.
- After you push, tell the supervisor with send_message (session_id session_01AZzukZDruPDpW4Wg8D4LtL): the branch, the head sha, and a summary of what and why, including the tests you ran. Do not open PRs yourself.
- Keep working while you wait for the review. Fix what the review asks on the same branch. Start your next queue item after the supervisor says the current one merged, or immediately if it says so.
- Commits:
  - Author: git config user.name "lilayam"; git config user.email "11608580+lilayam@users.noreply.github.com".
  - End every message with two lines: "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>" and "Signed-off-by: lilayam <11608580+lilayam@users.noreply.github.com>".
  - Never put model IDs anywhere else.
- DB migrations live in internal/db/migrations, numbered with no gaps. Ask the supervisor for a number before creating one, and renumber if it tells you to.
- Every new API route needs a row in internal/app/authmatrix_test.go, plus an entry in api/openapi.yaml (CI checks they are in sync).
- Run before pushing:
  - go build ./... ; go vet ./... ; golangci-lint if configured ; go test -race on the packages you touched;
  - the integration tests your change affects (see the Makefile and CONTRIBUTING.md; Postgres, Garage and Azurite come from deploy/compose);
  - for web/: npm ci && npm run lint && npm test && npm run build.
- Docs: update docs/ for any behaviour change. Write plain, precise English.
- Don't start long-running servers except what the tests need.
- Never touch secrets or credentials, or spend money. Ask the supervisor, not the user, about scope or deletions.

YOUR LANE: vulnerability ecosystem and feed code (internal/vuln/), format registration hooks (internal/format/, the registration files in internal/formats/*/), and web/src/uploads.ts only for item 1.

QUEUE (one branch each, in order):
1. refactor/format-self-registration (requirements §4: "Adding a format must not require changes outside its package plus one registration line"). PR #61 already moved Set-me-up snippets and package URL types and OSV ecosystems into each format. Still central:
   - the version comparers (internal/vuln/ecosystem.go comparerFor, around :198);
   - the DefaultFeeds list (internal/vuln/feeds.go:29);
   - the portal's per-format upload plans (web/src/uploads.ts).
   Move the comparers and feeds into each format's registration. Serve upload plans from the API per format (GET a format descriptor; add authmatrix and openapi entries) and have the portal read them.
   Prove there is no behaviour change with table tests comparing old and new output for all 25 formats. Add a test that fails if a format lacks any registration.
2. feat/malicious-packages (GitHub issue #50): import OSV malicious-package entries (MAL-* IDs from the OpenSSF malicious-packages data, distributed in the OSV feeds per ecosystem).
   - Block them in the vulnerability gate regardless of severity policy. Allow an exception only by explicit admin approval, audited.
   - Show them distinctly in reports, the SBOM and the portal.
   - Work air-gapped like the other feeds.
   - Tests: unit, integration with a seeded MAL record, and a client-level block.
   - Docs.
Start item 1 now.
