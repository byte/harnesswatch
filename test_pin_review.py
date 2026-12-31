"""Selective comparison updates. All identifiers in these fixtures are local test values."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from dashboard_model import Session
import change_notes
import engine
import harnesswatch
import reports
import pin_review


class PinReviewTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.path, self.before, self.after = (root / name for name in ("run", "before", "after"))
        self.first = dict(app="Claude", ip="192.0.2.1", port=443, protocol="tcp4", event="FIRST",
                          workload="build", profile="work", scope="public", first_sent=25,
                          subject=dict(component="bundle", confidence="inferred", version="1", method="kernel-path"),
                          destination=dict(method="numeric socket only"), detail="private canary")
        self.changed = dict(self.first, subject=dict(self.first["subject"], version="2"))
        self.added = dict(self.first, port=444)
        self.write(self.first)
        self.review(pin=self.before)
        self.write(self.changed, self.added)

    def write(self, *events, platform="macOS"):
        status = dict(app="Monitor", event="STATUS", platform=platform, evidence_enabled=True,
                      coverage=engine.capabilities("events", {"tcp4"}, ready=True))
        rows = [status, *events, dict(status, journal="end")]
        with self.path.open("w") as f:
            for i, row in enumerate(rows, 1):
                serialized = dict(schema=1, session="example", time="2026-12-31T12:00:00Z", event_id=i,
                                  collector=reports.COLLECTOR, capabilities=f"events-{i if i == len(rows) else 1}",
                                  source="events", journal="row")
                serialized.update(row)
                print(json.dumps(serialized), file=f)

    def review(self, **options):
        with contextlib.redirect_stdout(io.StringIO()) as log:
            reports.review(self.path, **options)
        return log.getvalue()

    def test_counts_snapshot_includes_all_events_and_survives_report_replacement(self):
        prior = self.before.read_bytes()
        plan = reports.review(self.path, baseline=self.before, plan_only=True)
        preview = self.review(share=reports.PREVIEW_SHARE)
        self.assertEqual(json.loads(preview), {"schema": 1, "counts": {"FIRST": 2, "STATUS": 2}})
        self.path.write_bytes(b"private replacement")
        plan.counts.save(self.after)
        self.assertEqual(self.after.read_bytes(), preview.encode("ascii"))
        with self.assertRaises(FileExistsError):
            plan.counts.save(self.before)
        self.assertEqual(self.before.read_bytes(), prior)

    def ids(self, pin=None):
        preview = self.review(baseline=pin or self.before)
        self.assertNotIn("canary", preview)
        return re.findall(r"^Change ([0-9]+-[a-f0-9]+) ", preview, re.M)

    def test_explicit_replacement_retains_unselected_comparison_and_rollback(self):
        original = self.before.read_bytes()
        version, port = self.ids()
        self.assertFalse(self.after.exists())
        self.review(baseline=self.before, choices=[version], pin=self.after)
        self.assertEqual(self.before.read_bytes(), original)
        if os.name != "nt":
            self.assertEqual(self.after.stat().st_mode & 0o777, 0o400)
        self.assertNotIn("canary", self.after.read_text())
        self.assertEqual(len(self.ids(self.after)), 1)
        self.assertEqual(self.ids(), [version, port])
        for path, changes in ((self.before, ["version changed"]), (self.after, [])):
            compare = reports.Comparison(SimpleNamespace(profile="work", workload="build", include_local=False,
                                                         baseline=path, context=None))
            self.assertEqual(compare.annotate("events", "FIRST", "Claude", dict(self.changed)), changes)
            self.assertEqual(compare.annotate("events", "FIRST", "Claude", dict(self.added)), ["new port"])
        with self.assertRaises(FileExistsError):
            self.review(baseline=self.before, choices=[port], pin=self.after)

    def test_rotated_label_adds_a_peer_without_replacing_the_old_one(self):
        labels = dict(method="local annotation", host="api.example", operator="Example",
                      expires="2030-01-01T00:00:00Z")
        self.write(dict(self.first, destination=labels))
        baseline = self.before.with_name("labeled")
        self.review(pin=baseline)
        self.write(dict(self.first, ip="192.0.2.2", destination=dict(labels, operator="Different")))
        preview = self.review(baseline=baseline)
        self.assertIn("different address for pinned host label", preview)
        self.assertIn("operator differs for pinned host label", preview)
        self.review(baseline=baseline, choices=self.ids(baseline), pin=self.after)
        _, *rows = reports.read(self.after)
        self.assertEqual({(r["ip"], r["operator"]) for r in rows},
                         {("192.0.2.1", "Example"), ("192.0.2.2", "Different")})
        self.assertFalse(self.ids(self.after))

    def test_multiple_observations_do_not_retire_an_existing_variant(self):
        self.write(self.first, self.changed, self.added)
        self.review(baseline=self.before, choices=self.ids(), pin=self.after)
        header, *rows = reports.read(self.after)
        self.assertEqual(header["pin_count"], 3)
        self.assertEqual({(p["version"], p["port"]) for p in rows}, {("1", 443), ("2", 443), ("1", 444)})
        self.assertFalse(self.ids(self.after))

    def test_local_signal_approval_does_not_accept_network_change(self):
        self.write(self.changed, dict(event="LOG", app="OpenCode", signal="share-sync", detail="private canary"))
        _, signal = self.ids()
        self.review(baseline=self.before, choices=[signal], pin=self.after)
        header, row = reports.read(self.after)
        self.assertEqual(header["signals"], [["OpenCode", "share-sync"]])
        self.assertEqual(row["version"], "1")
        self.assertEqual(len(self.ids(self.after)), 1)

    def test_sift_indicator_acceptance_preserves_visible_warning_and_redaction(self):
        summary = dict(categories=["GPU"], names=["fvch"], title_state="generic", unmapped=0, empty=0)
        event = dict(app="Claude", event="CACHE", signal="sift-chrome", status="pixel key only",
                     field_summary=summary, local_title="private canary")
        self.write(self.first, event)
        old = self.path.with_name("chrome")
        self.review(pin=old)
        summary.update(title_state="sensitive", unmapped=1)
        self.write(self.changed, event)
        preview = self.review(baseline=old)
        token, = [line.split()[1] for line in preview.splitlines()
                  if line.startswith("Change ") and "possible chat title" in line]
        self.review(baseline=old, choices=[token], pin=self.after)
        header, item = reports.read(self.after)
        self.assertEqual(item["version"], "1")
        self.assertEqual(header["chrome_sift_indicators"], ["GPU", "possible chat title", "title present"])
        self.assertNotRegex(self.after.read_text(), "canary|fvch|local_title")
        comparison = reports.Comparison(SimpleNamespace(profile="work", workload="build", include_local=False,
                                                        baseline=self.after, context=None))
        fields = dict(event, source="events", time="2026-12-31T12:00:00Z")
        self.assertIn("unmapped fields", " ".join(comparison.annotate("events", "CACHE", "Claude", fields)))
        watch = Session()
        watch.record(fields)
        alert, = watch.snapshot()["alerts"]
        self.assertTrue(alert.important)
        self.assertIn("Possible chat title", alert.reason)
        self.assertNotIn("canary", preview + repr(alert))

    def test_missing_selection_damage_stale_and_cross_scope_fail_before_creation(self):
        token = self.ids()[0]
        for choices in ((), [token, token], ["0-" + token.split("-")[1]]):
            with self.assertRaises(ValueError):
                self.review(baseline=self.before, choices=choices, pin=self.after)
        for test in (dict(port=445), dict(profile="home"), dict(workload="other"), dict(scope="local-and-public")):
            self.write(dict(self.first, **test))
            with self.assertRaises(ValueError):
                self.review(baseline=self.before, choices=[token], pin=self.after)
        self.write(self.changed, platform="Linux")
        with self.assertRaises(ValueError):
            self.ids()
        self.write(self.changed, self.added)
        self.path.write_bytes(b"".join(self.path.read_bytes().splitlines(keepends=True)[:-1]))
        with self.assertRaises(ValueError):
            self.review(baseline=self.before, choices=[token], pin=self.after)
        self.assertFalse(self.after.exists())

    def test_no_imported_extra_fields_or_partial_output(self):
        altered = self.after.with_name("altered")
        header, row = reports.read(self.before)
        altered.write_text(json.dumps(header) + "\n" + json.dumps(dict(row, unknown="canary")) + "\n")
        with self.assertRaises(ValueError):
            self.ids(altered)
        altered.write_text(json.dumps(dict(header, pin_count=2)) + "\n" + json.dumps(row) + "\n")
        with self.assertRaises(ValueError):
            list(reports.read(altered))

    def test_first_pin_selection_has_no_default_acceptance_or_console_output(self):
        self.write(self.changed, self.added, dict(event="LOG", app="OpenCode", signal="share-sync"))
        with contextlib.redirect_stdout(io.StringIO()) as log:
            plan = reports.review(self.path, plan_only=True)
            self.assertEqual(len(plan.changes), 3)
            version, port, signal = plan.changes
            for invalid in ([], [signal.token], [port.token, port.token]):
                with self.assertRaises(ValueError):
                    plan.save(self.after, invalid)
                self.assertFalse(self.after.exists())
            pin_review.save_reviewed(self.path, None, self.after, [port.token])
        self.assertFalse(log.getvalue())
        header, peer = reports.read(self.after)
        self.assertEqual((header["signals"], peer["port"]), ([], 444))

    def test_desktop_rechecks_both_inputs_on_save(self):
        plan = reports.review(self.path, baseline=self.before, plan_only=True)
        self.assertIn("Version   1 → 2", plan.changes[0].details(plan.old))
        token = plan.changes[0].token
        self.write(self.changed)
        with self.assertRaises(ValueError):
            pin_review.save_reviewed(self.path, self.before, self.after, [token])
        self.assertFalse(self.after.exists())
        self.write(self.changed, self.added)
        alternate = self.before.with_name("another")
        self.review(pin=alternate)
        with self.assertRaises(ValueError):
            pin_review.save_reviewed(self.path, alternate, self.after, [token])
        self.assertFalse(self.after.exists())

    def test_exact_snooze_expires_rearms_and_never_accepts_or_hides_activity(self):
        plan = reports.review(self.path, baseline=self.before, plan_only=True)
        variant, port = plan.changes
        with patch("change_notes.today", return_value="2026-12-31"):
            plan.save(self.after, [], {port.token: dict(note="Local label", through="2026-12-31")})
        self.assertEqual(list(reports.read(self.after))[1:], list(reports.read(self.before))[1:])
        self.assertEqual(len(self.ids(self.after)), 2)
        args = SimpleNamespace(profile="work", workload="build", include_local=False,
                               baseline=self.after, context=None)
        compare = reports.Comparison(args)
        status = next(reports.read(self.path))
        compare.annotate("events", "STATUS", "Monitor", status)
        session = Session()
        for day, quiet in [("2026-12-31", True), ("2027-01-01", False)]:
            display = {}
            row = dict(self.added, source="events", time=day + "T00:00:00Z")
            with patch("change_notes.today", return_value=day):
                row["changes"] = compare.annotate("events", "FIRST", "Claude", row, display)
            self.assertEqual(row["changes"], ["new port"])
            self.assertIs(display["quiet"], quiet)
            self.assertNotIn("Local label", json.dumps(row))
            self.assertIn("Local label", " ".join(display["lines"]))
            session.record(row, True, display["lines"], quiet=display["quiet"])
            self.assertEqual(session.snapshot()["badges"], int(not quiet))
        self.assertEqual(len(session.snapshot()["alerts"]), 2)
        accepted = self.path.with_name("accepted")
        revision = reports.review(self.path, baseline=self.after, plan_only=True)
        self.assertIn("Local label", self.review(baseline=self.after))
        revision.save(accepted, [revision.changes[1].token])
        self.assertNotIn("Local label", accepted.read_text())
        self.assertEqual(len(self.ids(accepted)), 1)
        cleared = self.path.with_name("cleared")
        revision.save(cleared, [], {revision.changes[1].token: None})
        self.assertNotIn("change_notes", cleared.read_text())
        self.assertEqual(len(self.ids(cleared)), 2)

    def test_notes_do_not_follow_unrelated_owners_versions_platforms_or_destinations(self):
        plan = reports.review(self.path, baseline=self.before, plan_only=True)
        plan.save(self.after, [], {plan.changes[1].token: dict(note="Local label", through=change_notes.today())})
        args = SimpleNamespace(profile="work", workload="build", include_local=False,
                               baseline=self.after, context=None)
        for delta in [dict(port=445), dict(protocol="udp4"),
                      *(dict(subject=dict(self.added["subject"], **change)) for change in
                        (dict(version="2"), dict(method="sampled kernel path"), dict(parents=["Amp"]),
                         dict(component="shared-host"), dict(confidence="name-only")))]:
            compare = reports.Comparison(args)
            compare.annotate("events", "STATUS", "Monitor", next(reports.read(self.path)))
            shown = {}
            compare.annotate("events", "FIRST", "Claude", dict(self.added, **delta), shown)
            self.assertFalse(shown)
        for platform in (None, "Linux"):
            compare = reports.Comparison(args)
            if platform:
                compare.annotate("events", "STATUS", "Monitor", dict(next(reports.read(self.path)), platform=platform))
            shown = {}
            compare.annotate("events", "FIRST", "Claude", dict(self.added), shown)
            self.assertFalse(shown)

    def test_note_input_rejections_before_creation(self):
        plan = reports.review(self.path, baseline=self.before, plan_only=True)
        token = plan.changes[0].token
        valid = dict(note="Work", through="")
        for invalid in [dict(note="bad/path"), dict(note="A"*81), dict(note="bad\\nline"), dict(note=""),
                        dict(through="2026-02-29"), dict(through="2000-01-01"), dict(extra="bad")]:
            with self.assertRaises(ValueError):
                plan.save(self.after, [], {token: dict(valid, **invalid)})
        with self.assertRaises(ValueError):
            plan.save(self.after, [token], {token: valid})
        with self.assertRaises(ValueError):
            change_notes.checked({"a"*64: dict(valid, note="bad/path")})
        with self.assertRaises(ValueError):
            change_notes.checked({f"{i:064x}": valid for i in range(129)})
        self.write(dict(self.changed, subject=dict(self.changed["subject"], component="shared-host")),
                   dict(event="LOG", app="OpenCode", signal="share-sync"))
        plan = reports.review(self.path, baseline=self.before, plan_only=True)
        for change in plan.changes:
            with self.assertRaises(ValueError):
                plan.save(self.after, [], {change.token: dict(valid, through=change_notes.today())})
        with self.assertRaises(ValueError):
            pin_review.save_reviewed(self.path, self.before, self.after, [], {token: valid})
        self.assertFalse(self.after.exists())

    def test_cli_rejects_accidental_full_pin_or_live_approval(self):
        for flags in (["--review", "run", "--baseline", "old", "--pin", "new"],
                      ["--accept-change", "123"], ["--review", "run", "--baseline", "old", "--share", "new"]):
            with patch("sys.argv", ["hw", *flags]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    harnesswatch.main()
