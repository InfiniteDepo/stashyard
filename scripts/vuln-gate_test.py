#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Tests for scripts/vuln-gate.py against the reports in scripts/testdata/vuln-gate, trimmed from real
# govulncheck v1.11.0 and pip-audit 2.10.1 runs: golang.org/x/text v0.3.5 with language.Parse called (reachable) or
# only imported (unreachable), and requests 2.19.0 with its old dependencies.
#
# Run: python3 scripts/vuln-gate_test.py (CI runs it before the scans, in the Vulnerability scan workflow).
import datetime
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.join(HERE, "vuln-gate.py")
DATA = os.path.join(HERE, "testdata", "vuln-gate")
TODAY = datetime.datetime.now(datetime.timezone.utc).date()


def days(n):
    return (TODAY + datetime.timedelta(days=n)).isoformat()


def exception(id, tool="govulncheck", expires=None, **extra):
    fields = {"id": f'"{id}"', "tool": f'"{tool}"', "reason": '"Test fixture."',
              "reviewer": '"@example-reviewer"', "expires": expires or days(30)}
    fields.update(extra)
    return "[[exception]]\n" + "".join(f"{k} = {v}\n" for k, v in fields.items() if v is not None)


class GateTest(unittest.TestCase):
    def gate(self, tool, *reports, exceptions=""):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "exceptions.toml")
            with open(path, "w", encoding="utf-8") as f:
                f.write(exceptions)
            p = subprocess.run(
                [sys.executable, "-I", GATE, "--exceptions", path, tool,
                 *(os.path.join(DATA, r) for r in reports)],
                capture_output=True, text=True, check=False)
        return p.returncode, p.stdout + p.stderr

    # govulncheck

    def test_reachable_fails(self):
        rc, out = self.gate("govulncheck", "govulncheck-reachable.json")
        self.assertEqual(rc, 1, out)
        self.assertIn("vulnerable: GO-2021-0113", out)
        self.assertIn("golang.org/x/text/language.Parse", out)
        # The others are only in imported packages or the required module.
        self.assertIn("not reachable from our code (not failing): GO-2022-1059", out)
        self.assertNotIn("vulnerable: GO-2022-1059", out)

    def test_unreachable_passes(self):
        rc, out = self.gate("govulncheck", "govulncheck-unreachable.json")
        self.assertEqual(rc, 0, out)
        self.assertIn("not reachable from our code (not failing): GO-2021-0113", out)

    def test_exception_by_id(self):
        rc, out = self.gate("govulncheck", "govulncheck-reachable.json", exceptions=exception("GO-2021-0113"))
        self.assertEqual(rc, 0, out)
        self.assertIn("excepted until", out)
        self.assertIn("(1 excepted)", out)

    def test_exception_by_alias(self):
        for alias in ("CVE-2021-38561", "GHSA-ppp9-7jff-5vj2"):
            rc, out = self.gate("govulncheck", "govulncheck-reachable.json", exceptions=exception(alias))
            self.assertEqual(rc, 0, f"{alias}: {out}")

    def test_failed_scan_fails(self):
        rc, out = self.gate("govulncheck", "govulncheck-failed.json")
        self.assertEqual(rc, 2, out)
        self.assertIn("did not finish", out)

    def test_wrong_report_kind_fails(self):
        rc, out = self.gate("govulncheck", "pip-audit-clean.json")
        self.assertEqual(rc, 2, out)
        rc, out = self.gate("pip-audit", "govulncheck-unreachable.json")
        self.assertEqual(rc, 2, out)

    def test_missing_report_fails(self):
        rc, out = self.gate("govulncheck", "no-such-report.json")
        self.assertEqual(rc, 2, out)

    # Exceptions

    def test_expired_fails_even_when_unused(self):
        rc, out = self.gate("govulncheck", "govulncheck-unreachable.json",
                            exceptions=exception("GO-2021-0113", expires=days(-1)))
        self.assertEqual(rc, 1, out)
        self.assertIn("expired on", out)

    def test_expires_today_passes(self):
        rc, out = self.gate("govulncheck", "govulncheck-reachable.json",
                            exceptions=exception("GO-2021-0113", expires=days(0)))
        self.assertEqual(rc, 0, out)

    def test_more_than_90_days_ahead_fails(self):
        rc, out = self.gate("govulncheck", "govulncheck-reachable.json",
                            exceptions=exception("GO-2021-0113", expires=days(91)))
        self.assertEqual(rc, 1, out)
        self.assertIn("more than 90 days ahead", out)
        rc, out = self.gate("govulncheck", "govulncheck-reachable.json",
                            exceptions=exception("GO-2021-0113", expires=days(90)))
        self.assertEqual(rc, 0, out)

    def test_malformed_entries_fail(self):
        cases = {
            "missing reviewer": exception("GO-2021-0113", reviewer=None),
            "missing reason": exception("GO-2021-0113", reason='""'),
            "expires must be a TOML date": exception("GO-2021-0113", expires=f'"{days(30)}"'),
            "not a string or a time": exception("GO-2021-0113", expires=f"{days(30)}T00:00:00Z"),
            "tool must be one of": exception("GO-2021-0113", tool="trivy"),
            "unknown keys": exception("GO-2021-0113", owner='"x"'),
            "duplicate id": exception("GO-2021-0113") + exception("GO-2021-0113"),
            "must be an array of tables": 'exception = "GO-2021-0113"\n',
            "must be a table": 'exception = ["GO-2021-0113"]\n',
        }
        for want, toml in cases.items():
            rc, out = self.gate("govulncheck", "govulncheck-reachable.json", exceptions=toml)
            self.assertEqual(rc, 1, f"{want}: {out}")
            self.assertIn(want, out)

    def test_invalid_toml_fails(self):
        rc, out = self.gate("govulncheck", "govulncheck-unreachable.json", exceptions="[[exception]\n")
        self.assertEqual(rc, 2, out)
        self.assertIn("cannot read the exceptions", out)

    def test_tool_mismatch_is_reported_as_such(self):
        rc, out = self.gate("govulncheck", "govulncheck-reachable.json",
                            exceptions=exception("GO-2021-0113", tool="pip-audit"))
        self.assertEqual(rc, 1, out)
        self.assertIn("tool mismatch: exception GO-2021-0113 is for pip-audit", out)
        self.assertNotIn("vulnerable: GO-2021-0113", out)

    def test_unused_exception_is_noted(self):
        rc, out = self.gate("govulncheck", "govulncheck-unreachable.json", exceptions=exception("GO-2099-0001"))
        self.assertEqual(rc, 0, out)
        self.assertIn("exception GO-2099-0001 matched nothing", out)

    # pip-audit

    def test_pip_audit_vulnerable_fails(self):
        rc, out = self.gate("pip-audit", "pip-audit-vulnerable.json", "pip-audit-clean.json")
        self.assertEqual(rc, 1, out)
        self.assertIn("4 problem(s)", out)
        self.assertIn("vulnerable: PYSEC-2018-28", out)
        self.assertIn("requests==2.19.0", out)

    def test_pip_audit_exceptions_by_alias(self):
        ex = "".join(exception(i, tool="pip-audit") for i in
                     ("GHSA-x84v-xcm2-53pg", "CVE-2023-32681", "PYSEC-2024-60", "GHSA-65pc-fj4g-8rjx"))
        rc, out = self.gate("pip-audit", "pip-audit-vulnerable.json", exceptions=ex)
        self.assertEqual(rc, 0, out)
        self.assertIn("(4 excepted)", out)

    def test_pip_audit_clean_passes(self):
        rc, out = self.gate("pip-audit", "pip-audit-clean.json")
        self.assertEqual(rc, 0, out)

    def test_pip_audit_empty_report_fails(self):
        rc, out = self.gate("pip-audit", "pip-audit-empty.json")
        self.assertEqual(rc, 2, out)
        self.assertIn("lists no dependencies", out)


if __name__ == "__main__":
    unittest.main()
