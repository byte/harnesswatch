import contextlib
import datetime as dt
import io
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import reports
import harnesswatch as hw


class ReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.file = self.dir / "report"
        self.pin = self.dir / "ref"
        self.row = dict(schema=1, source="events", session="s", time="2026-01-01T00:00:00+00:00",
                        event="FIRST", app="Claude", ip="1.1.1.1", port=443, protocol="tcp4",
                        scope="public", profile="work", workload="test",
                        subject=dict(component="bundle", version="4", image="abcdef"),
                        detail="CANARY", destination=dict(host="service.example", operator="old"))
        self.file.write_text(json.dumps(self.row) + "\n")

    def test_coverage_review_and_pin_use_only_final_enums(self):
        coverage = hw.engine.capabilities("events", {"udp4"}, ready=True)
        coverage["owner"]["reason"] = "CANARY"
        status = dict(event="STATUS", time=self.row["time"], source="events", schema=1,
                      session="s", coverage=coverage, evidence_enabled=False,
                      losses={"sequence": 7, "CANARY": 3}, missing_counter_rows=2)
        rows = [self.row, dict(status, sleep_clock=True),
                dict(status, event="GAP", queue_delay_ms=630, wall_shift_ms=-4300, sleep_change_ms=750)]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in rows))
        share = self.dir / "counts"
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file, pin=self.pin)
            reports.review(self.file, share=share)
        self.assertIn("missing native sequence numbers 7", out.getvalue())
        self.assertIn("Peak reported output delay ms 630", out.getvalue())
        self.assertIn("Sleep detection | paired clocks", out.getvalue())
        self.assertIn("Peak reported wall clock change ms 4300", out.getvalue())
        self.assertIn("Peak reported sleep offset change ms 750", out.getvalue())
        self.assertNotIn("4300", share.read_text() + self.pin.read_text())
        self.assertIn("samples with missing byte readings 2", out.getvalue())
        self.assertNotIn("CANARY", out.getvalue() + self.pin.read_text())
        self.assertEqual(set(json.loads(share.read_text())), {"schema", "counts"})
        ref = reports.Comparison(SimpleNamespace(profile="work", workload="test", context=None,
                                                baseline=self.pin, network_only=True, include_local=False))
        fields = dict(coverage=hw.engine.capabilities("events", ready=True))
        self.assertEqual(ref.annotate("events", "STATUS", "Monitor", fields), [])
        fields["active"] = 0
        self.assertEqual(ref.annotate("events", "STATUS", "Monitor", fields),
                         ["udp4 observation changed from verified to untested"])
        fields["coverage"] = hw.engine.capabilities("sampled", ready=True)
        self.assertEqual(ref.annotate("sampled", "STATUS", "Monitor", fields),
                         ["collector changed from events to sampled"])

    def test_unverified_reason_counts_use_only_known_codes(self):
        items = [dict(event="UNVERIFIED", app="Monitor", time=self.row["time"], source="events",
                      schema=1, session="s", detail="PRIVATE", owner_gap=code)
                 for code in ("no-snapshot", "no-snapshot", "PRIVATE", [], None)]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in items))
        share = self.dir / "counts"
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file)
            reports.review(self.file, share=share)
        self.assertIn("No live or exit snapshot was available 2", out.getvalue())
        self.assertIn("Owner could not be verified 3", out.getvalue())
        self.assertNotIn("PRIVATE", out.getvalue() + share.read_text())
        self.assertNotIn("no-snapshot", share.read_text())

    def test_platform_and_optional_sources_use_trusted_enums_only(self):
        import linuxevents
        import windowsaudit
        before = reports.collector_snapshot("events", dict(platform="Linux",
            coverage=linuxevents.coverage(["tcp4", "tcp-bytes", "measured"], True, b"R3T")))
        reduced = reports.collector_snapshot("events", dict(platform="Linux",
            coverage=linuxevents.coverage(["udp4", "udp-bytes", "measured"], True, b"R3")))
        self.assertEqual(reports.coverage_changes(before, reduced, early=True),
                         ["tcp-bytes observation changed from verified to unavailable"])
        windows = reports.collector_snapshot("events", dict(platform="Windows",
            coverage=windowsaudit.coverage(["blocked"], True, True)))
        self.assertEqual(reports.coverage_changes(before, windows), ["platform changed from Linux to Windows"])
        permits = reports.collector_snapshot("events", dict(platform="Windows",
            coverage=windowsaudit.coverage([], True, False)))
        self.assertEqual(reports.coverage_changes(windows, permits, early=True),
                         ["blocked observation changed from verified to unavailable"])
        legacy = reports.collector_snapshot("events", dict(coverage=windowsaudit.coverage(["blocked"], True, True)))
        self.assertEqual(reports.coverage_changes(legacy, windows), [])
        for bad in (dict(platform="CANARY"), dict(platform="Windows"), {"tcp-bytes": "CANARY"},
                    dict(source="sampled"), dict(blocked="unavailable")):
            with self.assertRaises(ValueError):
                reports.checked_snapshot(dict(before, **bad))

    def test_reject_untrusted_capture_fields(self):
        for row in (dict(event="STATUS", sleep_clock="CANARY"), dict(event="GAP", wall_shift_ms=True),
                    dict(event="GAP", sleep_change_ms=2**64)):
            with self.assertRaises(ValueError):
                reports.CaptureHealth().record(row)
        for value in (False, -1, "CANARY", 2**64):
            with self.assertRaises(ValueError):
                reports.CaptureHealth().record(dict(event="GAP", heartbeat_age_ms=value))
        for changes in (dict(owner="CANARY"), dict(extra="CANARY"), dict(source="CANARY")):
            snapshot = dict.fromkeys(reports.FEATURES, "untested")
            snapshot["source"] = "events"
            snapshot.update(changes)
            with self.assertRaises(ValueError):
                reports.CaptureHealth().record(dict(event="STATUS", reference_collector=snapshot))

    def test_sampled_review_counts_new_lifecycles_once_and_preserves_legacy(self):
        peer = dict(self.row, event="KNOWN", source="sampled", first_sent=5, first_received=7)
        first = dict(peer, event="FIRST", flow=1)
        rows = [dict(peer, sampled_flow=1), first,
                dict(first, event="TRANSFER", sent_delta=3, received_delta=0),
                dict(first, event="END", estimated=True), dict(peer, port=444)]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file, pin=self.pin)
        self.assertEqual(out.getvalue().count("first sight | sent 5 B"), 2)
        self.assertIn("growth | sent 3 B", out.getvalue())
        self.assertEqual([r["count"] for r in reports.read(self.pin)], [1, 1])

    def test_review_bundle_hint_is_fixed_and_kept_out_of_policy_pins(self):
        rows = [dict(self.row, flow=i, subject=dict(self.row["subject"], function=hint))
                for i, hint in enumerate(("Desktop", "Bundled helper", "secret canary"), 1)]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file, pin=self.pin)
        self.assertIn("Inferred bundle functions Bundled helper, Desktop", out.getvalue())
        self.assertNotIn("secret canary", out.getvalue())
        entry, = reports.read(self.pin)
        self.assertEqual(entry["component"], "bundle")
        self.assertNotIn("function", entry)

    def test_server_function_is_advisory_for_both_macos_bundle_sources(self):
        for component in ("bundle", "bundle component", "shared-host", "cli"):
            owner = dict(component=component, function="Language server")
            expected = "Language server" if component in ("bundle", "bundle component") else None
            self.assertEqual(reports.bundle_function(owner), expected)
            self.assertIsNone(reports.bundle_function(dict(owner, function="server CANARY")))

    def test_review_matches_overlapping_sockets_and_keeps_initial_separate(self):
        first = dict(self.row, flow=1, first_sent=11, first_received=0)
        earlier = dict(first, flow=2, first_sent=19, time="2026-01-01T01:30:00+02:00")
        change = dict(first, event="TRANSFER", sent_delta=7, received_delta=0,
                      time="2026-01-02T00:00:00Z")
        rows = [first, earlier, change, dict(earlier, event="END"),
                dict(change, sent_delta=None, received_delta=2, discontinuity=True)]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file, pin=self.pin)
        self.assertIn("first sight | sent 30 B | received 0 B", out.getvalue())
        self.assertIn("growth | sent 7 B | received 2 B | incomplete readings 1", out.getvalue())
        entry, = reports.read(self.pin)
        self.assertEqual(entry["first"], earlier["time"])
        self.assertEqual(entry["last"], "2026-01-02T00:00:00+00:00")
        self.assertNotRegex(self.pin.read_text(), "sent|received|counter|growth")

    def test_review_withholds_cross_peer_and_interrupted_changes(self):
        first = dict(self.row, flow=1, protocol="udp4", first_sent=5, first_received=8)
        second = dict(first, flow=2, port=444, first_sent=12, counter_continuation=True)
        swap = dict(first, event="TRANSFER", counter_scope="socket",
                    destination_known=False, sent_delta=7, received_delta=1)
        rows = [first, second, swap, dict(second, event="TRANSFER", sent_delta=0, received_delta=1),
                dict(first, event="GAP", interrupted=2),
                dict(first, event="TRANSFER", sent_delta=100, received_delta=0)]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file)
        output = out.getvalue()
        self.assertIn("without a single confirmed peer\n  Observed growth | sent 107 B", output)
        self.assertIn("udp4 | socket readings | address observed | datagram recipients unknown", output)
        self.assertNotIn("growth | sent", output.partition("1.1.1.1 443")[2])
        self.assertIn("growth | sent 0 B | received 1 B", output)
        self.assertIn("continued sockets skipped 1", output)
        self.assertNotIn("sent 12 B", output)

    def test_review_keeps_missing_udp_peer_readings_out_of_pins(self):
        unknown = dict(schema=1, source="events", session="s", time=self.row["time"],
                       app="Amp", event="UNKNOWN", protocol="udp6", flow=1,
                       first_sent=5, first_received=0, destination_known=False)
        other = dict(unknown, event="TRANSFER", sent_delta=18, received_delta=0)
        rows = [self.row, unknown, other, dict(other, event="END")]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file, pin=self.pin)
        self.assertIn("Amp udp6 | socket readings | peer unavailable", out.getvalue())
        self.assertIn("first sight | sent 5 B", out.getvalue())
        self.assertIn("growth | sent 18 B", out.getvalue())
        self.assertNotIn("Amp", self.pin.read_text())
        self.assertIn("growth | sent unknown | received unknown", out.getvalue())

    def test_review_rejects_wrong_peer_and_invalid_counters(self):
        first = dict(self.row, flow=1)
        for bad in (dict(port=999), dict(app="Amp"), dict(sent_delta=True),
                    dict(received_delta=-1), dict(received_delta=2**64), dict(sent_delta="CANARY")):
            change = dict(first, event="TRANSFER", **bad)
            self.file.write_text(json.dumps(first) + "\n" + json.dumps(change) + "\n")
            with self.assertRaisesRegex(ValueError, "invalid report"), contextlib.redirect_stdout(io.StringIO()):
                reports.review(self.file, pin=self.pin)
            self.assertFalse(self.pin.exists())

    def test_diagnostic_review_accepts_only_known_sources_and_states(self):
        import diagnostics
        checks = diagnostics.Health().snapshot()
        status = dict(self.row, event="STATUS", diagnostic_reads=checks)
        self.file.write_text(json.dumps(status) + "\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            reports.review(self.file)
            reports.review(self.file, share=self.pin)
        self.assertIn("Amp log | pending | no successful read", output.getvalue())
        self.assertNotIn("Amp log", self.pin.read_text())
        for field in ("state", "last_success_s"):
            checks["Amp log"][field] = "CANARY"
            self.file.write_text(json.dumps(status) + "\n")
            with self.assertRaisesRegex(ValueError, "invalid report diagnostic"):
                reports.review(self.file)
            checks["Amp log"] = diagnostics.Health().snapshot()["Amp log"]
        checks["CANARY"] = checks.pop("Amp log")
        with self.assertRaisesRegex(ValueError, "invalid report diagnostic"):
            list(diagnostics.describe(checks))

    def test_network_only_apps_review_pin_and_reject_diagnostic_signals(self):
        apps = ("Cursor", "Grok")
        self.file.write_text("".join(json.dumps(dict(self.row, app=app)) + "\n" for app in apps))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file, pin=self.pin)
        self.assertEqual(hw.baseline(self.pin), {(app, "1.1.1.1", 443) for app in apps})
        for app in apps:
            self.assertIn(app, out.getvalue())
            self.file.write_text(json.dumps(dict(self.row, app=app, event="LOG", signal="share-sync")) + "\n")
            with self.assertRaisesRegex(ValueError, "invalid report signal"):
                reports.review(self.file)

    def test_opencode_pin_and_legacy_checks(self):
        import diagnostics
        for chrome in (False, True):
            checks = diagnostics.Health(chrome).snapshot()
            checks.pop("OpenCode log")
            self.assertEqual(len(list(diagnostics.describe(checks))), len(checks))
            diagnostics.validate_states({k: v["state"] for k, v in checks.items()})
        first = dict(self.row, app="OpenCode")
        event = dict(first, event="HISTORY", signal="catalog-fetch-failed", entries=7)
        status = dict(self.row, event="STATUS", evidence_enabled=True)
        self.file.write_text("".join(json.dumps(row) + "\n" for row in (first, event, status)))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file, pin=self.pin)
        self.assertIn("Model catalog GET models.dev/api.json failed", out.getvalue())
        self.assertIn("Diagnostic timestamps unavailable", out.getvalue())
        self.assertNotIn("CANARY", self.pin.read_text())
        self.assertIn("OpenCode", self.pin.read_text())
        with self.assertRaises(ValueError):
            reports.valid_signal("OpenCode", "telemetry-failure")

    def test_opencode_share_signals_are_allowlisted_in_review_and_pin(self):
        first = dict(self.row, app="OpenCode")
        rows = [first, dict(self.row, event="STATUS", evidence_enabled=True)]
        for signal in reports.OPENCODE:
            rows.append(dict(first, event="LOG", signal=signal, entries=1,
                             earliest_record="2026-01-02T10:00:00Z", latest_record="2026-01-02T10:00:00Z"))
            with self.assertRaises(ValueError):
                reports.valid_signal("Claude", signal)
        self.file.write_text("".join(json.dumps(row) + "\n" for row in rows))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file, pin=self.pin)
        self.assertIn("Diagnostic timestamps 2026-01-02T10:00:00+00:00", out.getvalue())
        for signal, label in reports.OPENCODE.items():
            self.assertIn(label, out.getvalue())
            self.assertIn(signal, self.pin.read_text())
        self.assertNotIn("CANARY", out.getvalue() + self.pin.read_text())
        with self.assertRaises(ValueError):
            reports.valid_signal("OpenCode", "share-upload-confirmed")

    def test_snapshot_links_change_at_readiness_and_fallback(self):
        first = dict(self.row, event="STATUS", journal="row", collector=reports.COLLECTOR,
                     event_id=1, coverage=hw.engine.capabilities("events"), capabilities="events-1")
        second = dict(first, event_id=2, coverage=hw.engine.capabilities("sampled"),
                      source="sampled", capabilities="sampled-2")
        final = dict(second, event_id=3, journal="end")
        del final["coverage"]

        def read(*rows):
            self.file.write_text("".join(json.dumps(row) + "\n" for row in rows))
            return list(reports.read(self.file))

        self.assertEqual(read(first, second, final), [first, second, final])
        for bad in (dict(final, source="events"), dict(final, capabilities="events-1"),
                    dict(final, capabilities="sampled-3"), dict(final, collector="M1")):
            with self.assertRaisesRegex(ValueError, "invalid report"):
                read(first, second, bad)
        for bad in (dict(second, event="GAP"), dict(second, coverage={}),
                    dict(second, capabilities="sampled-1")):
            with self.assertRaisesRegex(ValueError, "invalid report"):
                read(first, bad, final)
        old = [dict(r, collector="M1", capabilities=r["source"] + "-1")
               for r in (first, second, final)]
        self.assertEqual(read(*old), old)

    def test_real_cli_replay_links_first_snapshot_and_ending(self):
        recording = self.dir / "recording"
        recording.write_text(json.dumps(["2026-01-02T00:00:00Z", "amp.1", "tcp4", 43,
                                          "1.1.1.1", 443, 0, 1]) + "\n")
        with contextlib.redirect_stdout(io.StringIO()), patch("sys.argv",
                ["hw", "--replay", str(recording), "--save", str(self.pin)]):
            self.assertEqual(hw.main(), 0)
        rows = list(reports.read(self.pin))
        self.assertEqual(rows[0]["coverage"]["collector"]["status"], "unavailable")
        self.assertTrue(all(r["capabilities"] == "replay-1" for r in rows))
        self.assertEqual(rows[-1]["journal"], "end")

    def test_partial_session_previews_only_and_rejects_sequence_damage(self):
        first = dict(self.row, journal="row", event_id=1)
        end = dict(first, event="STATUS", journal="end", event_id=2)
        self.file.write_text(json.dumps(first) + "\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            reports.review(self.file)
        self.assertIn("Incomplete session", output.getvalue())
        for action in ("pin", "share"):
            with self.assertRaisesRegex(ValueError, "incomplete session"):
                reports.review(self.file, **{action: self.pin})
            self.assertFalse(self.pin.exists())
        with self.assertRaisesRegex(ValueError, "incomplete session"):
            hw.baseline(self.file)
        for rows in ([first, end, end], [first, dict(end, session="other")],
                     [first, dict(end, event_id=3)], [first, self.row], [end]):
            self.file.write_text("".join(json.dumps(row) + "\n" for row in rows))
            with self.assertRaisesRegex(ValueError, "invalid report"):
                list(reports.read(self.file))

    def test_live_writer_keeps_order_and_freezes_records_while_storage_blocks(self):
        release = threading.Event()
        entered = threading.Event()
        ledger = reports.LiveJournal(self.file.parent / "live")
        original = ledger.append

        def stall(data, number):
            entered.set()
            if not release.wait(3):
                raise RuntimeError("timeout")
            original(data, number)

        ledger.append = stall
        try:
            ledger.write(dict(self.row, event_id=1, journal="row"))
            self.assertTrue(entered.wait(2))
            second = dict(self.row, event="STATUS", event_id=2, journal="end")
            ledger.write(second)
            second["journal"] = "changed"
            self.assertFalse(ledger.failed)
        finally:
            release.set()
            ledger.close()
        self.assertFalse(ledger.worker.is_alive())
        self.assertEqual([r["event_id"] for r in reports.read(self.file.parent / "live")], [1, 2])

    def test_slow_storage_retires_report_without_marking_prefix_complete(self):
        for fault in ("full", "timeout", "oversize"):
            with self.subTest(fault=fault), contextlib.redirect_stdout(io.StringIO()) as out:
                release, entered = threading.Event(), threading.Event()
                path = self.dir / fault
                ledger = reports.LiveJournal(path, capacity=1)
                original = ledger.append

                def stall(data, number):
                    entered.set()
                    if not release.wait(3):
                        raise RuntimeError("timeout")
                    original(data, number)

                ledger.append = stall
                try:
                    ledger.write(dict(self.row, journal="row", event_id=1))
                    self.assertTrue(entered.wait(2))
                    ledger.write(dict(self.row, event_id=2, journal="row",
                                      detail="CANARY" * (12000 if fault == "oversize" else 1)))
                    if fault == "timeout":
                        ledger.close(timeout=0)
                    ledger.write(dict(self.row, event="STATUS", event_id=3, journal="end"))
                    self.assertTrue(ledger.failed)
                finally:
                    release.set()
                    ledger.close()
                self.assertFalse(ledger.worker.is_alive())
                self.assertEqual(out.getvalue().count("Report incomplete"), 1)
                self.assertNotIn("CANARY", out.getvalue())
                self.assertEqual([r["event_id"] for r in reports.read(path, preview=True)], [1])
                with self.assertRaisesRegex(ValueError, "incomplete session"):
                    reports.review(path, pin=self.pin)
                self.assertFalse(self.pin.exists())

    def test_desktop_report_failure_reaches_inbox_before_stop_and_keeps_capture(self):
        import dashboard_model
        import tray
        desktop = dashboard_model.Session()
        desktop.begin_history()
        notified = threading.Event()

        def notice(message):
            desktop.report_failure(message)
            notified.set()

        with patch.object(reports, "private_file") as create:
            create.return_value.write.side_effect = OSError("PRIVATE-CANARY")
            ledger = reports.LiveJournal(self.pin, on_failure=notice)
            try:
                ledger.write(dict(self.row, event_id=1))
                self.assertTrue(notified.wait(2))
                state = desktop.status()
                self.assertTrue(state["report_incomplete"])
                self.assertEqual((state["state"], state["gaps"]), ("Degraded", 1))
                self.assertFalse(desktop.stop.is_set())
                self.assertFalse(desktop.history_snapshot()[1])
                desktop.record(dict(self.row, time="2026-01-01T00:00:01Z", flow=2))
                self.assertEqual(desktop.snapshot()["peers"][0].flows, 1)
            finally:
                ledger.close()
        self.assertFalse(ledger.worker.is_alive())
        self.assertTrue(ledger.failed)
        snapshot = desktop.snapshot()
        alert, = snapshot["alerts"]
        self.assertTrue(alert.important and alert.badge)
        self.assertEqual(alert.target, ("Coverage", ()))
        self.assertIn("Report incomplete", tray.recent([alert]))
        self.assertIn("Check free space", str(snapshot["notices"]))
        self.assertNotIn("PRIVATE-CANARY", str(snapshot))

    def test_write_or_close_failure_is_reported_once_without_raw_errors(self):
        for fault in ("short", "write", "close"):
            with self.subTest(fault=fault), patch.object(reports, "private_file") as create:
                f = create.return_value
                f.write.side_effect = lambda data: len(data)
                ledger = reports.Journal(self.pin)
                ledger.write(dict(self.row, event_id=1))
                if fault == "short":
                    f.write.side_effect = lambda data: 7
                elif fault == "write":
                    f.write.side_effect = OSError("CANARY")
                f.close.side_effect = OSError("CANARY")
                output = io.StringIO()
                with contextlib.redirect_stdout(output), patch.object(reports.os, "ftruncate") as trim:
                    if fault != "close":
                        ledger.write(dict(self.row, event_id=2))
                        ledger.write(dict(self.row, event_id=3))
                        trim.assert_called_once_with(f.fileno(), len(f.write.call_args_list[0].args[0]))
                        self.assertEqual(f.write.call_count, 2)
                    ledger.close()
                self.assertTrue(ledger.failed)
                self.assertEqual(output.getvalue().count("GAP"), 1)
                self.assertIn("event 1", output.getvalue())
                self.assertNotIn("CANARY", output.getvalue())

    def test_legacy_zero_uuid_is_unavailable_in_review_and_pin(self):
        self.row["subject"]["image"] = "00000000-0000-0000-0000-000000000000"
        self.file.write_text(json.dumps(self.row) + "\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            reports.review(self.file, pin=self.pin)
        self.assertIn("image ID unavailable", output.getvalue())
        self.assertIsNone(json.loads(self.pin.read_text())["image"])

    def test_owner_methods_stay_separate_and_allowlisted(self):
        rows = [dict(self.row, subject=dict(self.row["subject"], method=method))
                for method in ("kernel-path", "exit snapshot and recent CLI image", "CANARY")]
        self.file.write_text("".join(json.dumps(row) + "\n" for row in rows))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            reports.review(self.file, pin=self.pin)
        self.assertIn("exit snapshot and recent CLI image", out.getvalue())
        self.assertNotIn("CANARY", out.getvalue() + self.pin.read_text())
        self.assertEqual({r["owner_method"] for r in reports.read(self.pin)},
                         {"kernel-path", "exit snapshot and recent CLI image", None})

    def test_pin_and_compare(self):
        with contextlib.redirect_stdout(io.StringIO()):
            reports.review(self.file, pin=self.pin)
        self.assertEqual(self.pin.stat().st_mode & 0o777, 0o400)
        self.assertNotIn("CANARY", self.pin.read_text())
        self.assertEqual(hw.baseline(self.pin), {("Claude", "1.1.1.1", 443)})
        original = self.pin.read_bytes()
        with self.assertRaises(FileExistsError), contextlib.redirect_stdout(io.StringIO()):
            reports.review(self.file, pin=self.pin)
        self.assertEqual(original, self.pin.read_bytes())
        args = SimpleNamespace(profile="work", workload="test", include_local=False,
                               context=None, baseline=self.pin)
        comparison = reports.Comparison(args)
        fields = dict(ip="1.1.1.1", port=443, protocol="tcp4", subject=self.row["subject"])
        self.assertEqual(comparison.annotate("events", "FIRST", "Claude", fields),
                         ["host unavailable", "operator unavailable"])
        self.assertFalse(comparison.annotate("events", "FIRST", "Claude", fields))
        args.include_local = True
        local = reports.Comparison(args)
        self.assertIn("scope changed", local.annotate("events", "FIRST", "Claude", fields))
        self.assertEqual(self.pin.read_bytes(), original)

    def test_signal_changes_do_not_inherit_endpoints_or_raw_values(self):
        rows = [self.row, dict(self.row, event="STATUS", evidence_enabled=True),
                dict(self.row, event="HISTORY", signal="sift-cache", local_title="PRIVATE")]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with contextlib.redirect_stdout(io.StringIO()):
            reports.review(self.file, pin=self.pin)
        reference = list(reports.read(self.pin))
        self.assertEqual(reference[0]["signals"], [["Claude", "sift-cache"]])
        self.assertNotIn("ip", reference[0])
        self.assertNotIn("signals", reference[1])
        self.assertNotRegex(self.pin.read_text(), "PRIVATE|CANARY")
        args = SimpleNamespace(profile="work", workload="test", include_local=False,
                               context=None, baseline=self.pin)
        compare = reports.Comparison(args).annotate
        self.assertFalse(compare("events", "CACHE", "Claude", dict(signal="sift-cache")))
        data = dict(signal="finch-worker")
        self.assertIn("historical", compare("events", "HISTORY", "Claude", data)[0])
        self.assertIn("peer unknown", compare("events", "LOG", "Claude", data)[0])
        self.assertFalse(compare("events", "LOG", "Claude", data))
        self.assertNotIn("destination", data)
        args.network_only = True
        compare = reports.Comparison(args).annotate
        self.assertEqual(compare("events", "STATUS", "Monitor", {}), ["evidence coverage changed"])
        self.assertFalse(compare("events", "STATUS", "Monitor", {}))

    def test_source_failure_diff_works_without_a_new_peer_and_preserves_pin(self):
        import diagnostics
        checks = diagnostics.Health().snapshot()
        checks["Amp log"].update(state="checked", last_success_s=1.55)
        status = dict(self.row, event="STATUS", evidence_enabled=True, diagnostic_reads=checks)
        self.file.write_text(json.dumps(self.row) + "\n" + json.dumps(status) + "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            reports.review(self.file, pin=self.pin)
        original = self.pin.read_bytes()
        self.assertNotIn(b"last_success_s", original)
        args = SimpleNamespace(profile="work", workload="test", include_local=False,
                               context=None, baseline=self.pin)
        annotate = reports.Comparison(args).annotate
        self.assertFalse(annotate("events", "STATUS", "Monitor", status))
        checks["Amp log"]["state"] = "permission denied"
        message = "Amp log check changed from checked to permission denied"
        self.assertEqual(annotate("events", "STATUS", "Monitor", status), [message])
        self.assertFalse(annotate("events", "STATUS", "Monitor", status))
        self.file.write_text(json.dumps(status) + "\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            reports.review(self.file)
        self.assertIn(message, output.getvalue())
        self.assertEqual(self.pin.read_bytes(), original)
        status["reference_checks"]["Amp log"] = "CANARY"
        self.file.write_text(json.dumps(status) + "\n")
        with self.assertRaisesRegex(ValueError, "invalid report diagnostic reference"):
            reports.review(self.file)
        args.baseline = self.file
        self.file.write_text(json.dumps(dict(event="SIGNALS", signals=[], enabled=True,
                                             diagnostic_states=status["reference_checks"])))
        with self.assertRaisesRegex(ValueError, "invalid report diagnostic reference"):
            reports.Comparison(args)

    def test_known_sift_signal_can_gain_fields_without_new_peer(self):
        old = dict(categories=["GPU"], names=["fvch"], title_state="generic",
                   unmapped=0, empty=0)
        history = dict(self.row, event="HISTORY", signal="sift-cache", entries=1,
                       field_summary=old, status="pixel key only", local_title="CANARY")
        rows = [self.row, dict(self.row, event="STATUS", evidence_enabled=True), history]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with contextlib.redirect_stdout(io.StringIO()):
            reports.review(self.file, pin=self.pin)
        original = self.pin.read_bytes()
        ref = next(reports.read(self.pin))
        self.assertEqual(ref["sift_indicators"], ["GPU", "title present"])
        self.assertNotRegex(original.decode(), "CANARY|generic|fvch")
        args = SimpleNamespace(profile="work", workload="test", include_local=False,
                               context=None, baseline=self.pin)
        compare = reports.Comparison(args).annotate
        self.assertFalse(compare("events", "CACHE", "Claude", dict(history)))
        summary = dict(old, title_state="sensitive", categories=["user ID", "GPU"],
                       names=["ui", "fvch"], unmapped=1)
        fresh = dict(signal="sift-cache", field_summary=summary,
                     status="HTTP 200 + pixel + Sift certificate")
        for kind, label in [("HISTORY", "historical"), ("CACHE", "newly observed")]:
            fields = dict(fresh)
            diff = compare("events", kind, "Claude", fields)
            self.assertIn(label, diff[0])
            self.assertEqual(fields["sift_added"], ["cached Sift response", "possible chat title",
                                                    "unmapped fields", "user ID"])
            self.assertNotIn("destination", fields)
            self.assertFalse(compare("events", kind, "Claude", dict(fresh)))
            self.assertIn("absent from reference", reports.signal_summary(fields))
        self.assertEqual(self.pin.read_bytes(), original)

    def test_sift_changes_require_compatible_known_indicators(self):
        args = SimpleNamespace(profile="work", workload="test", include_local=False,
                               context=None, baseline=self.pin)
        signals = dict(schema=1, event="SIGNALS", enabled=True, signals=[["Claude", "sift-cache"]])
        self.pin.write_text(json.dumps(signals))
        summary = dict(categories=["GPU"], names=[], title_state="sensitive", unmapped=0, empty=0)
        row = dict(signal="sift-cache", field_summary=summary, status="pixel key only")
        self.assertFalse(reports.Comparison(args).annotate("events", "CACHE", "Claude", row))
        for bad in (["CANARY"], ["GPU", "GPU"], [42]):
            self.pin.write_text(json.dumps(dict(signals, sift_indicators=bad)))
            with self.assertRaisesRegex(ValueError, "invalid report Sift indicators"):
                reports.Comparison(args)
        for bad in (["CANARY"], ["user ID"]):
            with self.assertRaises(ValueError):
                reports.signal_summary(dict(row, sift_added=bad))

    def test_discovery_and_file_ranges_survive_reverse_batches_and_legacy(self):
        a = dict(self.row, event="HISTORY", signal="sift-cache",
                 oldest_file="2025-06-10T00:00:00Z", newest_file="2025-06-15T00:00:00Z",
                 observed="2026-01-01T00:00:08Z")
        b = dict(a, oldest_file="2025-03-01T00:00:00Z", newest_file="2025-04-01T00:00:00Z",
                 observed="2026-01-01T00:00:04Z")
        legacy = dict(a, newest_file="2025-05-01T00:00:00Z")
        del legacy["oldest_file"]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in [self.row, a, b, legacy]))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reports.review(self.file, pin=self.pin)
        result = out.getvalue()
        self.assertIn("Discovered 2026-01-01T00:00:04+00:00 through 2026-01-01T00:00:08+00:00", result)
        self.assertIn("Cache file modification times 2025-03-01T00:00:00+00:00 through "
                      "2025-06-15T00:00:00+00:00 | partial dates", result)
        self.assertNotIn("2025-", self.pin.read_text())

    def test_invalid_retained_times_cannot_reach_display_or_pin(self):
        event = dict(self.row, event="LOG", signal="statsig-accepted", app="Codex",
                     earliest_record="2026-01-01T00:00:00Z")
        for bad in ("CANARY", 123, "2025-12-20T00:00:00Z", "2026-01-02T00:00:00"):
            self.file.write_text(json.dumps(self.row) + "\n" + json.dumps(dict(event, latest_record=bad)))
            with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(ValueError):
                reports.review(self.file, pin=self.pin)
            self.assertNotIn("CANARY", out.getvalue())
            self.assertFalse(self.pin.exists())

    def test_review_distinguishes_signal_time_outcome_and_title_without_values(self):
        summary = dict(categories=["user ID", "GPU"], names=["ui", "fvch"],
                       title_state="sensitive", unmapped=2, empty=1)
        history = dict(self.row, event="HISTORY", signal="sift-cache", entries=3,
                       status="pixel key only", local_title="CANARY", field_summary=summary)
        rows = [self.row, history, dict(history, event="CACHE", entries=1,
                                        status="HTTP 200 + pixel + Sift certificate"),
                dict(self.row, event="LOG", app="Codex", signal="statsig-accepted"),
                dict(self.row, event="LOG", app="Antigravity", signal="clearcut-response",
                     response_status=503)]
        self.file.write_text("".join(json.dumps(r) + "\n" for r in rows))
        preview = io.StringIO()
        with contextlib.redirect_stdout(preview):
            reports.review(self.file, pin=self.pin)
        output = preview.getvalue()
        self.assertIn("HISTORY Claude | 3 | Sift", output)
        self.assertIn("CACHE Claude | 1 | Sift", output)
        self.assertIn("pixel key only", output)
        self.assertIn("HTTP 200 + pixel", output)
        self.assertIn("GPU (fvch)", output)
        self.assertIn("SENSITIVE possible chat title", output)
        self.assertIn("HTTP 202", output)
        self.assertIn("HTTP 503", output)
        self.assertNotIn("CANARY", output)
        self.assertNotRegex(self.pin.read_text(), "CANARY|sensitive|fvch")
        destination = self.dir / "counts"
        with contextlib.redirect_stdout(io.StringIO()):
            reports.review(self.file, share=destination)
        self.assertEqual(json.loads(destination.read_text()), dict(schema=1, counts={
            "HISTORY": 1, "CACHE": 1, "FIRST": 1, "LOG": 2}))

    def test_untrusted_field_descriptions_are_never_rendered(self):
        good = dict(categories=["GPU"], names=["fvch"], title_state="generic",
                    unmapped=1, empty=0)
        for change in [dict(names=["CANARY"]), dict(categories=["CANARY"]),
                       dict(title_state="CANARY"), dict(names=["ui"]), dict(empty=True)]:
            invalid = dict(self.row, event="CACHE", signal="sift-cache",
                           field_summary=dict(good, **change))
            self.file.write_text(json.dumps(invalid))
            output = io.StringIO()
            with self.assertRaises(ValueError), contextlib.redirect_stdout(output):
                reports.review(self.file, pin=self.pin)
            self.assertFalse(self.pin.exists())
            self.assertNotIn("CANARY", output.getvalue())

    def test_untrusted_signal_is_never_printed_or_pinned(self):
        for value in ("CANARY", "telemetry-failure"):
            self.file.write_text(json.dumps(dict(self.row, event="LOG", signal=value)))
            output = io.StringIO()
            with self.assertRaises(ValueError), contextlib.redirect_stdout(output):
                reports.review(self.file, pin=self.pin)
            self.assertNotIn(value, output.getvalue())
            self.assertFalse(self.pin.exists())

    def test_distinct_new_images_and_crossed_version_pairs(self):
        peer = reports.key(self.row)
        first = dict(self.row, component="bundle", version="4", image="one")
        second = dict(first, version="5", image="two")
        self.assertEqual(reports.changes([first, second], peer, dict(first, version="5")),
                         ["new combination of known attributes"])
        self.assertFalse(reports.changes([first, second], peer, second))
        with contextlib.redirect_stdout(io.StringIO()):
            reports.review(self.file, pin=self.pin)
        args = SimpleNamespace(profile="work", workload="test", include_local=False,
                               context=None, baseline=self.pin)
        compare = reports.Comparison(args)
        for image, expected in [("one", True), ("two", True), ("one", False)]:
            fields = dict(ip=peer[1], port=peer[2], protocol=peer[3],
                          subject=dict(self.row["subject"], image=image))
            diff = compare.annotate("events", "FIRST", "Claude", fields)
            self.assertEqual("image changed" in diff, expected)

    def test_cli_reads_one_baseline_snapshot_and_matches_legacy_rows(self):
        recording = self.dir / "replay"
        recording.write_text(json.dumps(["2026-01-02T00:00:00Z", "Claude.1", "tcp4", 42,
                                         "1.1.1.1", 443, 0, 1]) + "\n")
        for event in ("PIN", "FIRST"):
            self.file.write_text(json.dumps(dict(self.row, event=event)) + "\n")
            args = ["hw", "--replay", str(recording), "--baseline", str(self.file)]
            with contextlib.redirect_stdout(io.StringIO()) as output, patch("sys.argv", args), \
                    patch("reports.read", wraps=reports.read) as read:
                self.assertEqual(hw.main(), 0)
            read.assert_called_once_with(self.file)
            self.assertIn("KNOWN", output.getvalue())

    def test_index_preserves_variants_and_never_reparses_unrelated_peers(self):
        first = dict(self.row, event="PIN", component="bundle", version="4", image="one")
        second = dict(first, version="5", image="two")
        rows = [first, second, dict(first, port=8443, app="Amp"),
                dict(first, ip="2.2.2.2", port=8080)]
        self.pin.write_text("".join(json.dumps(r) + "\n" for r in rows))
        args = SimpleNamespace(profile="work", workload="test", include_local=False,
                               context=None, baseline=self.pin)
        comparison = reports.Comparison(args)
        peer = reports.key(first)
        index = comparison.pinned
        values = reports.attributes(first)
        with patch("reports.key", side_effect=AssertionError("unexpected full scan")):
            self.assertFalse(index.compare(peer, values))
            crossed = reports.attributes(dict(first, version="5"))
            self.assertEqual(index.compare(peer, crossed), ["new combination of known attributes"])
            self.assertEqual(index.compare(("Claude", "3.3.3.3", 8443, "tcp4"), values),
                             ["new address", "new port"])
            self.assertEqual(index.compare(("Claude", "3.3.3.3", 8080, "tcp4"), values),
                             ["new address"])
            self.assertEqual(index.compare(("Claude", "1.1.1.1", 8080, "tcp4"), values),
                             ["new port"])
            self.assertEqual(index.compare(("Codex", "1.1.1.1", 443, "tcp4"), values),
                             ["first app"])

    def test_hostname_comparison_needs_matching_scope_and_real_labels(self):
        first = dict(self.row, host="api.example", component="cli", operator="One", purpose="sync",
                     method="local annotation", first=self.row["time"], expires="2026-12-31T00:00:00Z")
        moved = dict(first, ip="2001:db8::1", protocol="tcp6", host="API.EXAMPLE.",
                     operator="Two", purpose="updates")
        address = ["new address", "different address for pinned host label"]
        differences = ["operator differs for pinned host label", "purpose differs for pinned host label"]

        def compare(row, prior=None):
            return reports.changes(prior or [first], reports.key(row), row)

        self.assertEqual(compare(moved), address + differences)
        self.assertEqual(compare(dict(moved, purpose="unknown", operator=None)), address)
        self.assertEqual(compare(dict(moved, protocol="udp6")), address)
        self.assertEqual(compare(dict(moved, port=8443)), ["new address", "new port", address[1]])
        self.assertEqual(compare(dict(first, host="other.example", port=8443)),
                         ["new port", "new host label on pinned address"])
        for attrs in (dict(profile="lab"), dict(component="helper"), dict(scope="local-and-public"),
                      dict(workload="changed"), dict(source="sampled"), dict(host="evilapi.example"),
                      dict(method="numeric socket only"), dict(host=None), dict(host="192.0.2.1"),
                      dict(expires=None), dict(expires=first["first"])):
            with self.subTest(attrs=attrs):
                self.assertEqual(compare(dict(moved, **attrs)), ["new address"])
                self.assertEqual(compare(moved, [dict(first, **attrs)]), ["new address"])
        self.assertEqual(compare(dict(moved, app="Amp")), ["first app"])
        self.assertEqual(compare(moved, [first, dict(first, ip="192.0.2.2", operator="Two")]),
                         address + [differences[1]])
        self.assertFalse(compare(moved, [first, moved]))

    def test_context_diffs(self):
        prior = dict(self.row, host="old.example", operator="old", purpose="telemetry",
                     component="bundle", version="4")
        for attr, value in [("operator", "new"), ("host", "new.example"), ("version", "5"),
                            ("purpose", "sync"), ("source", "sampled"), ("component", "cli"),
                            ("scope", "local-and-public"), ("profile", "guest"),
                            ("workload", "idle"), ("service", "gateway"), ("recipient", "other")]:
            self.assertEqual(reports.changes([prior], reports.key(prior), dict(prior, **{attr: value})),
                             [attr + " changed"])
        self.assertEqual(reports.changes([prior], ("Claude", "8.8.8.8", 443, "tcp4"), prior),
                         ["new address"])
        self.assertEqual(reports.changes([prior], ("Claude", "1.1.1.1", 80, "tcp4"), prior),
                         ["new port"])
        self.assertEqual(reports.changes([prior], ("Claude", "1.1.1.1", 443, "udp4"), prior),
                         ["new transport"])
        self.assertEqual(reports.current(dict(expires=self.row["time"]),
                                         dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc)), {})

    def test_count_preview_only_writes_the_requested_allowlisted_file(self):
        self.file.write_text(json.dumps(dict(self.row, detail="PRIVATE-CANARY", entries=700)) + "\n" +
                             json.dumps(dict(self.row, event="GAP", local_title="PRIVATE-CANARY")))
        expected = b'{"counts": {"FIRST": 1, "GAP": 1}, "schema": 1}\n'
        before = list(self.dir.iterdir())
        output = io.StringIO()
        with patch("sys.argv", ["hw", "--review", str(self.file), "--preview-share"]), \
                contextlib.redirect_stdout(output):
            self.assertEqual(hw.main(), 0)
        self.assertEqual(output.getvalue().encode(), expected)
        self.assertEqual(list(self.dir.iterdir()), before)
        with contextlib.redirect_stdout(io.StringIO()):
            reports.review(self.file, share=self.pin)
            with self.assertRaises(FileExistsError):
                reports.review(self.file, share=self.pin)
        self.assertEqual(self.pin.read_bytes(), expected)
        if os.name != "nt":
            self.assertEqual(self.pin.stat().st_mode & 0o777, 0o600)
        for flags in ([], ["--review", "a", "--share", "b"], ["--review", "a", "--pin", "b"],
                      ["--review", "a", "--baseline", "b"], ["--review", "a", "--dashboard"]):
            with patch("sys.argv", ["hw", "--preview-share", *flags]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                hw.main()

    def test_report_depth_is_bounded_independent_of_decoder_recursion(self):
        detail = json.dumps('}"\\' + '[{]' * 100 + '[[\\"')
        for n in (31, 32):
            line = '{"detail":' + detail + ',"rows":' + '[' * n + '1' + ']' * n + '}'
            self.file.write_text(line)
            if n == 31:
                row, = reports.read(self.file)
                self.assertEqual(row["detail"], json.loads(detail))
            else:
                with patch.object(reports.json, "loads", side_effect=AssertionError), \
                        self.assertRaisesRegex(ValueError, "nesting"):
                    list(reports.read(self.file))
        self.file.write_text(json.dumps(dict(self.row, fields=[{} for _ in range(200)])))
        self.assertEqual(len(list(reports.read(self.file))[0]["fields"]), 200)

    def test_invalid_frames_cannot_produce_partial_count_previews_or_exports(self):
        for extra in ('"event":"GAP"', '"s":{"x":1,"x":2}', '"schema":true', '"schema":1.0',
                      '"n":NaN', '"n":Infinity', '"n":-Infinity', '"n":1e999',
                      '"n":' + '[' * 2000 + '0' + ']' * 2000):
            line = '{"event":"FIRST","detail":"PRIVATE-CANARY",' + extra + '}'
            self.file.write_text(json.dumps(self.row) + "\n" + line)
            for action in (reports.PREVIEW_SHARE, self.pin):
                with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(ValueError) as error:
                    reports.review(self.file, share=action)
                self.assertNotIn("CANARY", str(error.exception))
                self.assertFalse(output.getvalue())
                self.assertFalse(self.pin.exists())
        self.file.write_text(json.dumps(dict(self.row, event_id=1, journal="row")))
        with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(ValueError):
            reports.review(self.file, share=reports.PREVIEW_SHARE)
        self.assertEqual(output.getvalue(), "")

    def test_share_counts_only_and_no_pin_replay(self):
        self.row["source"] = "replay"
        self.file.write_text(json.dumps(self.row))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            reports.review(self.file, share=self.pin)
        self.assertEqual(json.loads(self.pin.read_text()), {"schema": 1, "counts": {"FIRST": 1}})
        self.assertNotRegex(buf.getvalue(), "CANARY|Claude|example|2026")
        with self.assertRaises(ValueError), contextlib.redirect_stdout(io.StringIO()):
            reports.review(self.file, pin=self.dir / "other")

    def test_inputs_refuse_linked_parents_and_nonregular_files(self):
        shortcut = self.dir / "shortcut"
        shortcut.symlink_to(self.dir, target_is_directory=True)
        recording = self.dir / "sample.jsonl"
        recording.write_text(json.dumps(["2026-01-01", "amp.1", "tcp4", 43,
                                         "1.1.1.1", 443, 0, 1]) + "\n")
        csv = self.dir / "legacy.csv"
        csv.write_bytes(b"\xef\xbb\xbfapp,remote_ip,port\r\nAmp,1.1.1.1,443\r\n")
        self.assertEqual(hw.baseline(csv), {("Amp", "1.1.1.1", 443)})
        with self.assertRaises(OSError):
            hw.baseline(shortcut / csv.name)
        with self.assertRaises(OSError):
            hw.replay([shortcut / recording.name], hw.Monitor(lambda *a, **kw: None))
        with self.assertRaises(OSError):
            reports.review(shortcut / self.file.name, pin=self.pin)
        with self.assertRaises(OSError):
            reports.private_file(shortcut / ".." / self.dir.name / self.pin.name)
        self.assertFalse(self.pin.exists())
        fifo = self.dir / "pipe"
        os.mkfifo(fifo)
        self.pin.symlink_to(self.file)
        for item in (self.pin, fifo, self.dir):
            with self.assertRaisesRegex(ValueError, "invalid report file"):
                list(reports.read(item))

    def test_input_swap_after_stat_never_reads_replacement(self):
        replacement = self.dir / "second"
        replacement.write_text("CANARY")
        original = os.open

        def swap(name, flags, *args, **kwargs):
            if name == self.file.name and kwargs.get("dir_fd") is not None:
                replacement.replace(self.file)
            return original(name, flags, *args, **kwargs)

        with patch.object(reports.os, "open", side_effect=swap), \
                self.assertRaisesRegex(ValueError, "changed during open"):
            list(reports.read(self.file))

    def test_no_symlink_output_or_overwrite(self):
        link = self.dir / "shortcut"
        link.symlink_to(self.dir, target_is_directory=True)
        with self.assertRaises(OSError):
            reports.private_file(link / "new")
        self.pin.symlink_to(self.file)
        with self.assertRaises(FileExistsError):
            reports.private_file(self.pin)
        self.assertIn("CANARY", self.file.read_text())

    def test_untrusted_fields_do_not_enter_terminal(self):
        self.row["destination"]["host"] = "\x1b[2JPRIVATE"
        self.file.write_text(json.dumps(self.row))
        with self.assertRaises(ValueError):
            reports.review(self.file, pin=self.pin)
        self.assertFalse(self.pin.exists())
