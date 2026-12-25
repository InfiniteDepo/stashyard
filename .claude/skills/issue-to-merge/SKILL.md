---
name: issue-to-merge
description: Use when someone names a Stashyard issue to take all the way to merge-ready pull requests, for example "do issue #N", "issue to merge #N", "get #N ready for merge" or "delegate #N". Also use when running a team of agents across several issues (a supervisor, leads and builders), or when asked to "start builders", "use more agents", "parallelize this" or why tokens are going fast.
---

# Issue to merge

A team of agents costs several times the tokens of one agent: Anthropic measures about 4x for one agent over chat, 3-10x for a multi-agent setup over one agent, and about 15x for its research system. The extra tokens only pay off when they buy work one agent could not do as well: parallel, independent pieces, or a fresh view for review. Most coding has fewer truly parallel pieces than it seems. Start with one agent, and add one only for a reason on the list below.

The person gives an issue number, or several. You lead: you split the work, delegate it, check what comes back and drive every pull request to merge-ready. The same skill is used, under the same name, in gitdepo.

## One issue

1. **Read and split.** Read the issue and the issues it links. List its requirements; split them into pull requests that each make sense on their own. Confirm with the owner what the issue is and does before anyone is asked to work on it.
2. **Delegate.** One builder per pull request, each in its own worktree, with a brief (below). Run dependent items in order.
3. **Test the way it will be used.** Tests first; the format's real client against a running instance where one exists.
4. **Open the pull request** with the template's headings, and what was and wasn't tested.
5. **Review with a fresh agent** that didn't write the code: correctness, regressions and security, plus a second, security-only review for permission, authentication, token or registry changes.
6. **Keep it green.** Fix CI failures in one push per round; never weaken a check.
7. **Ready to merge** when CI is green on the head, it merges cleanly with `main`, the reviews are done and every finding is fixed or on LATER. Tell the owner, with the evidence, and merge only with their approval.
8. **Close the issue** once every requirement is merged or in a named follow-up issue.

## When to add an agent

Add an agent only for one of these:

- **Independent work.** A separate pull request touching different files, with no need to talk to the others while it works.
- **Context protection.** Reading many files, logs or test output whose bulk the lead would never use again. The agent returns a summary; the lead keeps only that.
- **A fresh review.** An independent reviewer who did not write the code and is not told the author's conclusion.

Do not add one for dependent steps, edits to the same files, small tasks you can do in a few tool calls, or splits by role (planner, coder, tester, reviewer) of one change. One agent builds a change and writes its tests; splitting that by role spends more on hand-offs than on work.

## Team shape

- **At most two builders at once per lead, and a cap on the whole team.** Past that, coordination costs more than it returns. If you want more, check whether two tasks should merge. Overlapping file ownership is a sign they should.
- **Split by knowledge, not by task.** Work that needs the same mental model (the same package, the same feature) stays with one agent.
- **A lead coordinates; it does not code.** It briefs, reviews, decides and reports. A supervisor over leads does the same one level up, and does small mechanical jobs itself (below).
- **Strongest model where judgement matters:** planning, security review, hard debugging. A cheaper model for routine coding, searches and summaries. Effort set to the task, not to the maximum.
- **Fewer, finished PRs beat many open ones.** When a lead's open PRs exceed its builder cap, it stops starting and finishes.

## Briefs

The brief is the only context a new agent has. Every brief states:

1. **The goal and the done condition.** What counts as finished, and the evidence wanted (tests that ran, CI result, file:line).
2. **Scope.** The files or packages it may touch and the ones it must not; what is out of scope and goes to a LATER list.
3. **What is already known or ruled out,** so it does not repeat that work.
4. **The rules** it must follow (point at this skill and the repository's rule files by path; do not paste them, since subagents do not inherit skills).
5. **The report format** (below), and that it reports only when done or blocked.

A vague brief causes duplicate work. A long brief is re-read on every turn the agent takes; keep it short and point at files instead of quoting them.

## Reports

- **One short report per event,** about 1,000-2,000 tokens at most, never a transcript. Format: READY TO MERGE / BLOCKED / IN PROGRESS / NEEDS DECISION / LATER, one line per PR, with its head commit.
- **Report only on an event:** a PR ready, a blocker, a decision needed, or the round done. No "still working" reports and no timers.
- **Never pull a worker's full transcript to answer a status question.** Use the last report, the PR's CI and the session's own summary. A full transcript in the lead's context is the single largest waste.

## Work rules that save tokens and prevent bugs

- **Tests first.** A failing test for the bug or behaviour, then the fix. Run the full local suite once, before the single push of the round. A verifier must be told to run the complete suite, or it tends to stop after a few tests.
- **One push per review round.** Batch every finding of a round into one push; each push is a full CI run.
- **One independent review per round,** covering correctness, regressions and security. Changes to permissions, authentication, tokens or registries get a second, security-only review and a regression test for each entry point.
- **Never weaken a check to get green.** No skipped, loosened or deleted tests, no CI edits by workers, no force-push or rebase of shared branches.
- **Develop merges only for the PR that is next in line.** A PR gets the base branch merged in only when it is otherwise ready and next to merge. Do not refresh every open PR each time the base branch moves; each refresh is a full local suite and a CI run, and the next merge breaks it again.
- **No edits to shared append-only files in PRs** (CLAUDE.md Learnings and similar). Put learnings in the PR description; one person collects them into one PR about once a day. Shared append-only files make every open PR conflict with every merge.
- **The supervisor does mechanical merges itself.** A conflict made only of appended lines, or a migration rename, takes minutes by hand; do not spend a builder run on it.
- **No repo-wide git operations in agents that share a checkout** (`git stash`, branch switches). Each agent works in its own worktree or clone.
- **Archive a worker as soon as its PR merges,** or when it is parked with nothing unpushed. Idle agents cost nothing in tokens but cost a container slot, and a container limit is easy to hit.

## Decisions that belong to the owner

Ask the owner, one question at a time, with context, options and a recommendation, for:

- what an issue is and does, before anyone is asked to work on it;
- product and security trade-offs (who may do what);
- money, credentials, secrets, deletions and scope changes.

Everything else has a sensible default: pick it, say so in the next report, and carry on.

## Signs of token waste, and the fix

| Sign | Fix |
|---|---|
| Many leads, few builders | Merge leads; a lead's work is review and decisions, not supervision of supervisors |
| Tokens falling faster than PRs merge | Cap builders, finish open PRs before starting, one push per round |
| Every PR conflicts after each merge | Stop PRs editing shared append-only files; next-in-line develop merges |
| Rounds that never converge | Tests first, a named done condition, and an independent reviewer per round |
| Status questions that take minutes | Answer from the last report and CI, never from a transcript |
| Workers blocked on a permission prompt or a question | Check needs-action states each round; answer or escalate at once |

## Sources

- Anthropic, How we built our multi-agent research system: https://www.anthropic.com/engineering/multi-agent-research-system
- Anthropic, Effective context engineering for AI agents: https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents
- Claude, Building multi-agent systems: when and how to use them: https://claude.com/resources/articles/building-multi-agent-systems-when-and-how-to-use-them
- Claude, How and when to use subagents in Claude Code: https://claude.com/blog/subagents-in-claude-code
- Claude Code docs, Manage costs effectively: https://code.claude.com/docs/en/costs
- Martin Fowler, The Orchestrator's Tax: https://martinfowler.com/articles/orchestrator-tax.html

## In this repository

- Base branch `main`, squash merges. Every commit needs a DCO `Signed-off-by`. PR headings: What and why, How it is tested, Checklist (see `CONTRIBUTING.md` and `.github/pull_request_template.md`).
- Security testing of a running instance: the `red-team` skill. Its findings never go anywhere public; this skill's review rules apply to the fixes.
