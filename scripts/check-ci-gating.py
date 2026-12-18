#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks how .github/workflows/ci.yml gates its jobs on the Changes job (scripts/ci-changes.sh), by evaluating
each job's and step's `if:` for each outcome of Changes:

- Changes failed: every job that needs it runs, and its first step ("The Changes job failed") fails it: nothing is
  skipped as if the change needed nothing.
- Documentation only (code=false): every code job is skipped, or, for a matrix job (whose skipped check would
  carry an unexpanded name), runs with every step but none skipped.
- Code (code=true, remote=false, portal=false): the code jobs run and the failing step does not; "Live upstreams"
  and "Portal performance" are skipped.
- Remote code (code=true, remote=true): "Live upstreams" runs too.
- Portal code (code=true, portal=true): "Portal performance" runs too; it is skipped in every other outcome
  but a failed Changes job.

Needs PyYAML (in requirements-docs.lock). Usage: scripts/check-ci-gating.py [.github/workflows/ci.yml]
"""

import re
import sys

import yaml

FAIL_STEP = "The Changes job failed"
# Jobs that need neither Changes nor its outputs: they run for every change.
ALWAYS = {"changes", "dco", "docs", "dependency-review"}
# Jobs gated on an output other than code, and that output.
OUTPUT = {"live": "remote", "portal-perf": "portal"}


def evaluate(expr, ctx):
    """Evaluates a GitHub Actions `if:` with the operators these workflows use; None when it reads steps.*."""
    if not isinstance(expr, str):
        return bool(expr)
    e = expr.strip()
    if e.startswith("${{") and e.endswith("}}"):
        e = e[3:-2].strip()
    if "steps." in e:
        return None
    e = e.replace("!contains(needs.*.result, 'failure')", str(not ctx["failure"]))
    e = e.replace("contains(needs.*.result, 'failure')", str(ctx["failure"]))
    for name, value in (("!cancelled()", True), ("cancelled()", False), ("always()", True), ("failure()", False),
                        ("success()", True)):
        e = e.replace(name, str(value))
    e = e.replace("needs.changes.result", repr(ctx["result"]))
    e = e.replace("needs.changes.outputs.code", repr(ctx["code"]))
    e = e.replace("needs.changes.outputs.remote", repr(ctx["remote"]))
    e = e.replace("needs.changes.outputs.portal", repr(ctx["portal"]))
    e = e.replace("github.event_name", repr("pull_request"))
    e = e.replace("&&", " and ").replace("||", " or ")
    e = re.sub(r"!(?!=)", " not ", e)
    # Only literals and operators may remain: anything else is an expression this check does not know.
    left = set(re.findall(r"[A-Za-z_][A-Za-z_.*]*", re.sub(r"'[^']*'", "''", e))) - {"True", "False", "and", "or", "not"}
    if left:
        raise ValueError(f"{expr!r}: unknown {sorted(left)}")
    return bool(eval(e, {"__builtins__": {}}, {}))  # noqa: S307 # the workflow's own expressions, rewritten above


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else ".github/workflows/ci.yml"
    with open(path) as f:
        jobs = yaml.safe_load(f)["jobs"]
    scenarios = {
        "changes failed": {"result": "failure", "code": "", "remote": "", "portal": "", "failure": True},
        "documentation only": {"result": "success", "code": "false", "remote": "false", "portal": "false",
                               "failure": False},
        "code": {"result": "success", "code": "true", "remote": "false", "portal": "false", "failure": False},
        "remote code": {"result": "success", "code": "true", "remote": "true", "portal": "false", "failure": False},
        "portal code": {"result": "success", "code": "true", "remote": "false", "portal": "true", "failure": False},
    }
    errors = []
    gated = [n for n in jobs if n not in ALWAYS]
    # The jobs gated on their own output must exist, so their checks below are not passed by a renamed job.
    for name in OUTPUT:
        if name not in gated:
            errors.append(f"{name}: no such job in {path}")
    for name in gated:
        job = jobs[name]
        needs = job.get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        if "changes" not in needs:
            errors.append(f"{name}: does not need changes")
            continue
        steps = job.get("steps", [])
        matrix = "strategy" in job
        output = OUTPUT.get(name, "code")
        if not steps or steps[0].get("name") != FAIL_STEP:
            errors.append(f"{name}: its first step is not {FAIL_STEP!r}")
            continue
        for scenario, ctx in scenarios.items():
            runs = evaluate(job.get("if", True), ctx)
            fails = runs and evaluate(steps[0]["if"], ctx)
            others = [evaluate(s.get("if", True), ctx) for s in steps[1:]]
            if scenario == "changes failed":
                if not (runs and fails):
                    errors.append(f"{name}, {scenario}: runs={runs}, fails={fails}; want it to run and fail")
                continue
            if fails:
                errors.append(f"{name}, {scenario}: the failing step runs")
            wanted = ctx[output] == "true"
            if matrix:
                if not runs:
                    errors.append(f"{name}, {scenario}: a matrix job is skipped (its check would stay pending)")
                elif not wanted and any(o for o in others if o is not None):
                    errors.append(f"{name}, {scenario}: a step runs, want every step skipped")
            elif runs != wanted:
                errors.append(f"{name}, {scenario}: runs={runs}, want {wanted}")
    for e in errors:
        print("FAIL:", e, file=sys.stderr)
    if errors:
        return 1
    print(f"ci gating: {len(gated)} jobs ok in {len(scenarios)} scenarios")
    return 0


if __name__ == "__main__":
    sys.exit(main())
