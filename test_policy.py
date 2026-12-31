import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import harnesswatch
import policy
import reports


RULE = dict(action="deny", profile="work", app="OpenCode", component="cli",
            ip="192.0.2.1", protocol="tcp4", port=443)
OWNER = dict(component="cli", method="kernel-path", confidence="inferred",
             user_scope="current user", role="socket-owner")
FLOW = dict(event="FIRST", source="events", app="OpenCode", subject=OWNER,
            direction="outbound", profile="work", protocol="tcp4", ip="192.0.2.1",
            port=443, time="2027-01-01T12:00:00+08:00", detail="PRIVATE-CANARY")


def draft(*rules, **overrides):
    data = dict(schema=1, version=1, default="allow", isolate=[], rules=list(rules))
    return dict(data, **overrides)


def evaluate(*rules, **changes):
    obs = policy.Observation.from_row(dict(FLOW, **changes))
    return policy.Policy.parse(draft(*rules)).evaluate(obs)


class PolicyTests(unittest.TestCase):
    def test_outbound_scope_boundaries(self):
        self.assertEqual(evaluate(RULE).action, "deny")
        for change in (dict(app="Claude"), dict(ip="192.0.2.2"), dict(port=80),
                       dict(profile="personal"), dict(subject=dict(OWNER, component="helper"))):
            self.assertEqual(evaluate(RULE, **change).action, "allow")
        wide = dict(RULE, ip="192.0.2.0/24", port=[1, 443])
        self.assertEqual(evaluate(wide, ip="192.0.2.254", port=1).action, "deny")
        self.assertEqual(evaluate(wide, ip="192.0.3.1").action, "allow")
        ipv6 = dict(RULE, ip="2001:db8::/64", protocol="tcp6")
        self.assertEqual(evaluate(ipv6, ip="2001:db8::1", protocol="tcp6").action, "deny")

    def test_no_backfill_or_fallthrough(self):
        for data in (dict(source="sampled"), dict(direction=None), dict(initial_inventory=True),
                     dict(subject=dict(OWNER, role="shared")), dict(subject=dict(OWNER, method="unknown")),
                     dict(subject=dict(OWNER, user_scope=None)), dict(subject=dict(OWNER, confidence="name-only")),
                     dict(profile=None), dict(protocol="udp4")):
            self.assertIsNone(evaluate(RULE, **data).action)
        for field in ("version", "image", "root"):
            self.assertIsNone(evaluate(dict(RULE, **{field: "Claude"}), dict(RULE, action="allow")).action)
        for field, value in (("suffix", "example.org"), ("host", "example.org"), ("party", "third-party"),
                             ("service", "tracking"), ("purpose", "telemetry")):
            rule = dict(RULE)
            rule.pop("ip")
            rule[field] = value
            result = evaluate(rule, dict(RULE, action="allow"),
                              destination=dict(host="example.org", method="local annotation", purpose="telemetry"))
            self.assertIsNone(result.action)
            self.assertIn("decision time", result.reason)

    def test_precedence_expiry_and_conflict(self):
        obs = policy.Observation.from_row(FLOW)
        global_rule = dict(RULE, profile="*", action="allow")
        self.assertEqual(evaluate(global_rule, RULE).winner, "rule 2")
        self.assertEqual(evaluate(dict(RULE, enabled=False)).winner, "default")
        self.assertEqual(evaluate(dict(RULE, expires="2027-01-01T04:00:00Z")).winner, "default")
        self.assertEqual(evaluate(dict(RULE, expires="2027-01-01T04:00:01Z")).winner, "rule 1")
        isolated = policy.Policy.parse(draft(global_rule, isolate=["OpenCode"]))
        self.assertEqual(isolated.evaluate(obs).winner, "isolation")
        conflicting = policy.Policy.parse(draft(dict(RULE, port=[100, 500]), dict(RULE, action="allow")))
        self.assertTrue(any("conflict" in w for w in conflicting.warnings(obs.at)))
        self.assertEqual(conflicting.evaluate(obs).action, "deny")

    def test_input_rejects_lossy_rules(self):
        for bad in (dict(ip="192.0.2.1/24"), dict(ip="::1"), dict(extra=True), dict(port=True),
                    dict(port=[443, 80]), dict(port=[0, 65536]), dict(action="ask"), dict(protocol="tcp"),
                    dict(profile="* "), dict(app="*"), dict(enabled=1), dict(host="example.org"),
                    dict(expires="2027-01-01"), dict(component="bad\nlabel"), dict(action=None)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policy.Policy.parse(draft(RULE, dict(RULE, **bad)))
        for obj in (draft(RULE, schema=True), draft(RULE, version=0), draft(RULE, isolate=["*"]),
                    draft(*([RULE] * 129))):
            with self.assertRaises(ValueError):
                policy.Policy.parse(obj)

    def test_summary_counts_only_authorization_candidates(self):
        sim = policy.Simulation(policy.Policy.parse(draft(RULE)))
        for kind in ("FIRST", "ATTEMPT", "CONNECTED", "TRANSFER", "END", "TCP_IO", "LOG",
                     "UNKNOWN", "GAP"):
            sim.record(dict(FLOW, event=kind))
        sim.record(dict(FLOW, direction=None))
        self.assertEqual(sim.counts["observations"], 2)
        for field in ("matched", "changed", "Would deny", "Indeterminate", "comparison unknown",
                      "unresolved", "gap notices"):
            self.assertEqual(sim.counts[field], 1)
        with self.assertRaises(ValueError):
            sim.record(dict(FLOW, source="replay"))

    def test_portable_targets_and_shared_host(self):
        win = dict(OWNER, method="Windows audit and live image")
        self.assertEqual(evaluate(RULE, event="DECISION", subject=win).action, "deny")
        self.assertIsNone(evaluate(RULE, event="DECISION", subject=dict(win, role="shared")).action)
        linux = dict(OWNER, method="Linux kernel executable name", confidence="name-only")
        self.assertIsNone(evaluate(RULE, event="TARGET", subject=linux).action)
        version = dict(OWNER, method="Linux version path", version="1.0.1",
                       component="Claude version path candidate")
        udp = dict(RULE, app="Claude", protocol="udp4", component=version["component"])
        self.assertEqual(evaluate(udp, app="Claude", protocol="udp4", event="TARGET",
                                  subject=version).action, "deny")


class PreviewCLITests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.rules = self.directory / "policy"
        self.data = self.directory / "private"
        self.rules.write_text(json.dumps(draft(RULE)))
        header = dict(schema=1, collector=reports.COLLECTOR, source="events", session="a",
                      time=FLOW["time"], app="Monitor", event="STATUS", capabilities="events-1", journal="row")
        self.rows = [dict(header, event_id=1, coverage={"collector": {"status": "verified"}}),
                     dict(header, event_id=2, **FLOW), dict(header, event_id=3, journal="end")]

    def invoke(self, *args):
        self.data.write_text("".join(json.dumps(r) + "\n" for r in self.rows))
        before = self.data.read_bytes()
        output = io.StringIO()
        with patch.object(sys, "argv", ["hw", "--review", str(self.data), "--preview-rules", str(self.rules),
                                        *args]), contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            result = harnesswatch.main()
        self.assertEqual(self.data.read_bytes(), before)
        self.assertNotIn("CANARY", output.getvalue())
        return result, output.getvalue()

    def test_completed_review_and_comparison(self):
        code, output = self.invoke()
        self.assertEqual(code, 0, output)
        self.assertIn("changed 1", output)
        self.assertIn("Would deny 1", output)
        code, output = self.invoke("--compare-rules", str(self.rules))
        self.assertEqual(code, 0)
        self.assertIn("changed 0", output)

    def test_no_results_from_incomplete_or_legacy_input(self):
        self.rows.pop()
        self.assertEqual(self.invoke()[0], 1)
        self.rows = [FLOW]
        self.assertEqual(self.invoke()[0], 1)
        self.assertNotIn("Would deny", self.invoke()[1])

    def test_private_errors_and_duplicate_keys(self):
        for raw in ("PRIVATE-CANARY", " " * 131073,
                    json.dumps(draft(RULE)).replace("{", '{"schema":1,', 1)):
            self.rules.write_text(raw)
            self.assertEqual(self.invoke()[0], 1)
        for flags in (["--share", "private"], ["--pin", "private"]):
            with self.assertRaises(SystemExit):
                self.invoke(*flags)
