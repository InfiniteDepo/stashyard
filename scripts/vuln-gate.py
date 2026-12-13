#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Decides whether a govulncheck or pip-audit report passes (make vulncheck, make pip-audit; CONTRIBUTING.md,
# "Known vulnerabilities in our dependencies"). It fails on:
#   - a reachable vulnerability (govulncheck: a vulnerable function our code calls), or any vulnerability pip-audit
#     reports, that no exception covers;
#   - an exception that is expired, expires more than 90 days ahead, or is incomplete or duplicated, whether or not
#     it still matches anything.
# Vulnerabilities govulncheck finds only in imported packages or required modules, not in code we call, are listed
# but do not fail.
#
# Usage: scripts/vuln-gate.py [--exceptions FILE] {govulncheck|pip-audit} REPORT.json [REPORT.json...]
# The reports are govulncheck -format json and pip-audit -f json output. Python 3.11 or later (tomllib).
import argparse
import datetime
import json
import sys
import tomllib

TOOLS = ("govulncheck", "pip-audit")
FIELDS = ("id", "tool", "reason", "reviewer", "expires")
MAX_DAYS = 90  # how far ahead an exception may expire, so each is reviewed again


def load_exceptions(path, today):
    """Returns the exceptions by id and a list of problems with the file."""
    with open(path, "rb") as f:
        doc = tomllib.load(f)
    entries = doc.get("exception", [])
    problems, by_id = [], {}
    if not isinstance(entries, list):
        return {}, [f"{path}: [[exception]] must be an array of tables"]
    for n, e in enumerate(entries, 1):
        if not isinstance(e, dict):
            problems.append(f"{path}: exception {n}: must be a table ([[exception]] with keys)")
            continue
        where = f"{path}: exception {n} ({e.get('id', 'no id')})"
        missing = [k for k in FIELDS if not e.get(k)]
        if missing:
            problems.append(f"{where}: missing {', '.join(missing)}")
            continue
        unknown = sorted(set(e) - set(FIELDS))
        if unknown:
            problems.append(f"{where}: unknown keys {', '.join(unknown)}")
        if e["tool"] not in TOOLS:
            problems.append(f"{where}: tool must be one of {', '.join(TOOLS)}")
        if not isinstance(e["expires"], datetime.date) or isinstance(e["expires"], datetime.datetime):
            problems.append(f"{where}: expires must be a TOML date such as 2027-03-31, not a string or a time")
            continue
        if e["expires"] < today:
            problems.append(f"{where}: expired on {e['expires']}; fix the vulnerability, or review the exception again")
        if e["expires"] > today + datetime.timedelta(days=MAX_DAYS):
            problems.append(f"{where}: expires more than {MAX_DAYS} days ahead ({e['expires']})")
        if e["id"] in by_id:
            problems.append(f"{where}: duplicate id")
        by_id[e["id"]] = e
    return by_id, problems


def read_json_stream(path):
    """govulncheck -format json writes a stream of JSON objects, not one document."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    dec, i, out = json.JSONDecoder(), 0, []
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return out
        obj, i = dec.raw_decode(text, i)
        out.append(obj)


def govulncheck_findings(paths):
    """Returns ({id: (aliases, summary, fixed, where)} for reachable vulnerabilities, the same for unreachable ones)."""
    reachable, other = {}, {}
    for path in paths:
        osv, findings, config, sbom, checked = {}, [], False, False, False
        for msg in read_json_stream(path):
            if "config" in msg:
                config = True
            if "SBOM" in msg:
                sbom = True
            # The last stage: govulncheck prints this after loading the packages and the database. It prints no
            # message when it finishes, so a scan that failed during this stage is caught only by its exit code
            # (make vulncheck stops on it).
            if msg.get("progress", {}).get("message", "").startswith("Checking the code against the vulnerabilities"):
                checked = True
            if "osv" in msg:
                osv[msg["osv"]["id"]] = msg["osv"]
            if "finding" in msg:
                findings.append(msg["finding"])
        if not config:
            raise ValueError(f"{path}: not a govulncheck -format json report")
        if not (sbom and checked):
            raise ValueError(f"{path}: the scan did not finish (no SBOM or no check of the code in the report)")
        for f in findings:
            entry = osv.get(f["osv"], {})
            trace = f.get("trace") or [{}]
            top = trace[0]
            # A finding whose first frame names a function is one our code reaches; package and module level
            # findings name only the package or the module.
            if top.get("function"):
                fn = (top.get("receiver", "") + "." if top.get("receiver") else "") + top["function"]
                where, into = f"{top.get('package', top.get('module', '?'))}.{fn}", reachable
            else:
                where, into = top.get("package") or top.get("module", "?"), other
            if f["osv"] in reachable:
                continue
            into[f["osv"]] = (
                entry.get("aliases", []),
                entry.get("summary", ""),
                f.get("fixed_version", "") or "none",
                where,
            )
            if into is reachable:
                other.pop(f["osv"], None)
    return reachable, other


def pip_audit_findings(paths):
    found = {}
    for path in paths:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        if not isinstance(doc, dict) or "dependencies" not in doc or "fixes" not in doc:
            raise ValueError(f"{path}: not a pip-audit -f json report")
        if not doc["dependencies"]:
            # Every requirement file we audit lists packages, so an empty report is a scan that went wrong.
            raise ValueError(f"{path}: the report lists no dependencies")
        for dep in doc["dependencies"]:
            if "skip_reason" in dep:
                raise ValueError(f"{path}: {dep['name']} was not audited: {dep['skip_reason']}")
            if "vulns" not in dep:
                raise ValueError(f"{path}: {dep.get('name', 'a dependency')} has no vulns list")
            for v in dep["vulns"]:
                where = f"{dep['name']}=={dep['version']}"
                if v["id"] in found and where not in found[v["id"]][3].split(", "):
                    # The same advisory in two packages: name both.
                    where = f"{found[v['id']][3]}, {where}"
                found[v["id"]] = (
                    v.get("aliases", []),
                    "",
                    ", ".join(v.get("fix_versions", [])) or "none",
                    where,
                )
    return found, {}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exceptions", default=".github/vuln-exceptions.toml")
    p.add_argument("tool", choices=TOOLS)
    p.add_argument("reports", nargs="+")
    args = p.parse_args(argv)

    today = datetime.datetime.now(datetime.timezone.utc).date()
    try:
        exceptions, problems = load_exceptions(args.exceptions, today)
    except (OSError, ValueError) as e:
        print(f"vuln-gate: cannot read the exceptions: {e}", file=sys.stderr)
        return 2
    try:
        if args.tool == "govulncheck":
            failing, informational = govulncheck_findings(args.reports)
        else:
            failing, informational = pip_audit_findings(args.reports)
    except (OSError, ValueError, KeyError) as e:
        print(f"vuln-gate: cannot read the report: {e}", file=sys.stderr)
        return 2

    used = set()
    for vid, (aliases, summary, fixed, where) in sorted(failing.items()):
        match = next((exceptions[i] for i in [vid, *aliases] if i in exceptions), None)
        line = f"{vid} ({', '.join(aliases) or 'no aliases'}) in {where}, fixed in {fixed}"
        if summary:
            line += f": {summary}"
        if match and match["tool"] == args.tool:
            used.add(match["id"])
            print(f"excepted until {match['expires']} ({match['reviewer']}): {line}")
        elif match:
            problems.append(f"tool mismatch: exception {match['id']} is for {match['tool']}, "
                            f"but {args.tool} reports it: {line}")
        else:
            problems.append(f"vulnerable: {line}")
    for vid, (aliases, summary, fixed, where) in sorted(informational.items()):
        print(f"not reachable from our code (not failing): {vid} in {where}, fixed in {fixed}: {summary}")
    for e in exceptions.values():
        if e["tool"] == args.tool and e["id"] not in used:
            print(f"note: exception {e['id']} matched nothing in this scan; remove it if it is no longer needed")

    if problems:
        print(f"\n{args.tool}: {len(problems)} problem(s):", file=sys.stderr)
        for line in problems:
            print(f"  {line}", file=sys.stderr)
        print("\nUpdate the dependency, or add a reviewed exception to "
              f"{args.exceptions} (CONTRIBUTING.md, \"Known vulnerabilities in our dependencies\").", file=sys.stderr)
        return 1
    print(f"{args.tool}: no vulnerabilities outside the reviewed exceptions ({len(failing)} excepted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
