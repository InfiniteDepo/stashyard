---
name: red-team
description: Run an authorized red-team (penetration and security test) of Stashyard against a local instance, and turn the findings into private triage and hardening PRs. Use when asked to security-test, pen-test or red-team Stashyard, or before a release or after a large new feature. Optional argument - a scope (all, auth, injection, rce, privesc, dos, ci, k8s, git-server, mcp) or a branch to test.
---

# Red team for Stashyard

This repository is **public**. A security finding written anywhere public (an issue, a PR, a comment, a commit
message, a pushed file) discloses it before it is fixed. Every rule below follows from that.

## Rules for the tester

- Attack only an instance you build and run yourself, in your own container or machine. Never attack any external
  host, any shared environment or anyone's production. Network use is limited to fetching dependencies and tools.
- Run the target under resource limits (for example 2 CPU and 2 GiB), with a timeout on every attack, so a
  successful denial of service does not take down the tester.
- No issues, PRs, comments or pushes, and no commits. Keep proofs of concept and reports under `/tmp/redteam`,
  outside the repository.
- Do not change product code except in throwaway copies used for a proof.
- Test `origin/main`, and also any open fix branch named in the request. Say which build each result comes from.
- Record which model actually served the session (the session details show it), and put it in the report.

## Scope checklist

Cover every area unless the request names a narrower scope. Prioritize by impact.

1. **Remote code execution.** Command and argument injection into every `exec.Command` (Trivy, git, archive
   tools), including file names or refs that start with `-` or contain shell metacharacters; template injection;
   unsafe deserialization; file writes through path traversal or symlinks to executable or config paths (git hooks
   and `core.*` config, Trivy config, DB and cache, plugins); archive extraction outside its directory; packages
   whose install or build scripts could run; SSRF into internal admin endpoints.
2. **Authentication and authorization.** API keys, tokens, sessions, LDAP, SSO and OIDC (alg confusion, audience
   and issuer, nonce and state), SCIM, bootstrap and break-glass paths; per-repository and per-action permission
   checks (read, deploy, delete, manage, admin); anonymous access; IDOR across repositories and virtual
   repositories; mass assignment; tokens kept after a password change or disable; races in permission checks.
3. **Privilege escalation and lateral movement.** Anonymous to user to deploy to admin; scoped or expired keys
   used beyond their scope; inside the container (process user, file permissions, capabilities,
   `readOnlyRootFilesystem`, seccomp); in Kubernetes (service account token, Role breadth, `hostPath`, privileged
   containers, admission policies); what one pod or one API key can reach next (database, blob store keys, stored
   upstream credentials, signing keys).
4. **Injection.** SQL (AQL and every dynamic column, filter and `ORDER BY`), header, log and template injection.
5. **Paths and archives.** Traversal in artifact paths, folder operations and uploads; zip slip, symlinks and
   decompression bombs in every archive and compressed-stream reader (one budget per operation, nested archives
   included); XXE and entity expansion in XML; metadata parsers for every format.
6. **SSRF.** Remote repository upstream URLs, redirects, webhooks, token realms and the Trivy DB fetch: cloud
   metadata, internal and IPv6 or IPv4-mapped addresses, DNS rebinding, and behaviour behind `HTTPS_PROXY`.
7. **Portal.** XSS (stored XSS through package metadata and READMEs), CSRF, CORS, clickjacking, security headers
   and cookie flags.
8. **Denial of service.** Measure each with numbers: CPU, memory, goroutines, file descriptors, and the latency of
   a normal client during the attack, and whether the server recovers.
   - Connections: slow headers, slow bodies, slow reads, idle keep-alives, connection exhaustion, oversized headers,
     HTTP/2 rapid reset and CONTINUATION floods.
   - Brute force: login, Basic auth on format endpoints, API keys, LDAP binds; per-IP and global rate limits,
     lockout, and the CPU cost of each failed password check.
   - Costly reads: page sizes and `limit` parameters, deep folder listings, tag lists and catalogs, npm packuments
     with thousands of versions, Maven and PyPI index rebuilds, AQL and search under their timeouts, in parallel.
   - Uploads: parallel publishes, temporary files left after aborts, open OCI upload sessions, oversized manifests.
   - Upstreams: a local malicious upstream that drips slowly, sends huge or compressed-bomb responses, loops
     redirects or holds connections; many concurrent requests for one uncached file (single-flight).
   - Background work: scans, rescans, garbage collection, replication and metadata jobs; bounded queues.
   - Leaks: memory and goroutine growth under at least 10 minutes of mixed load.
   - Parsing: ReDoS in every user-supplied pattern (globs, permission and cleanup rules, search); deeply nested
     JSON, XML and YAML.
9. **The vulnerability gate.** Can a client get a blocked package anyway: case or encoding tricks, other endpoints,
   virtual repositories, cache poisoning, a race between scan and serve?
10. **Secrets and crypto.** Secret storage at rest, secrets in logs, token entropy and comparison, password hashing,
    TLS defaults.
11. **Supply chain and CI.** govulncheck, npm audit, pip-audit, gosec, semgrep and osv-scanner; the Dockerfile and
    image; Helm (`securityContext`, NetworkPolicy, RBAC); the Terraform provider; GitHub Actions
    (`pull_request_target`, script injection, token permissions, unpinned actions, artifact and cache poisoning).
12. **New surfaces.** For a release that adds one, cover it in depth. For the Git server (ADR 0021): SSH, the Git
    smart-HTTP protocol, push and ref handling, hooks and config written into repositories, per-project pods and
    storage isolation, branch protection and merge checks, the Bitbucket REST API, MCP and its OAuth flow, and
    permission leaks in code search results.

## Method

Read the code first (`cmd/`, `internal/`, `web/`, `deploy/`, `.github/`), then confirm every suspicion against the
running instance with a minimal proof of concept. Mark each finding **CONFIRMED** (reproduced) or **SUSPECTED**
(code only). Do not report generic advice. Do list every real weakness, even one you could not exploit, under
observations.

## Report

Write `/tmp/redteam/REPORT.md`, then put its **full text in your final reply**. A cloud session usually cannot
message its supervisor back, and the files in its container are lost when it is archived, so the reply is the
lasting copy.

1. **Findings table**, most severe first: ID, title, class, severity (CVSS 3.1 vector and score),
   CONFIRMED or SUSPECTED, and the build tested.
2. **Each finding:** `file:line`, preconditions, reproduction with measured numbers, impact, and a concrete fix.
   Remote code execution and privilege escalation first, each confirmed one with the full chain.
3. **Observations:** weaknesses noticed but not exploited, with a severity.
4. **Coverage matrix:** every checklist area above as FOUND, SOUND (TESTED), SOUND (CODE-READ) or NOT CHECKED.
5. **Proof-of-concept index:** each script in `/tmp/redteam` with one line on what it does.
6. **Tools and model:** scanners run with their versions, and the model that served the session.

## For the supervisor running this skill

1. Get the owner's approval before starting a separate session: it costs usage. Start it with the repository and a
   prompt that names this skill and the scope (or pass the scope to `/red-team`).
2. Read results with the session's transcript (`list_events`), not messages. Check the coverage matrix and send a
   follow-up round for anything NOT CHECKED that matters.
3. Triage privately. Critical or High findings: open a private draft security advisory, and ask the owner before
   anything is published. Lower findings: fix in ordinary PRs.
4. Word fix PRs and commits as hardening: what changed, never how to exploit it. One PR per round, with a
   regression test for each confirmed finding.
5. After the fixes merge, have the same session re-test the fix branch or main, then ask it to print its reports in
   full and archive it.
6. Run this skill before each release and whenever a large new surface lands.
