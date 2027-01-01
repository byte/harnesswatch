import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import dashboard_model
import harnesswatch
import reports
from flows import Flows, SampledFlows
from volume import UploadWatch


class VolumeTests(unittest.TestCase):
    def test_crosses_per_app_once_without_first_readings(self):
        watch = UploadWatch(100)
        grow = dict(protocol="tcp6", sent_delta=50)
        self.assertIsNone(watch.observe("FIRST", "Codex", dict(grow, first_sent=9000)))
        self.assertIsNone(watch.observe("TRANSFER", "Codex", grow))
        self.assertIsNone(watch.observe("TRANSFER", "Amp", grow))
        self.assertIn("100 B", watch.observe("TRANSFER", "Codex", grow))
        self.assertIsNone(watch.observe("TRANSFER", "Codex", grow))
        self.assertIn("100 B", watch.observe("TRANSFER", "Amp", grow))
        self.assertEqual(watch.totals, {"Codex": 150, "Amp": 100})

    def test_excludes_uncertain_deltas_datagrams_and_reads(self):
        watch = UploadWatch(5)
        for changes in (dict(protocol="udp4"), dict(destination_known=False), dict(counter_scope="socket"),
                        dict(next_flow=1), dict(discontinuity=True), dict(sent_delta=True), dict(sent_delta=None)):
            row = dict(protocol="tcp4", sent_delta=10)
            row.update(changes)
            self.assertIsNone(watch.observe("TRANSFER", "Amp", row))
        self.assertFalse(watch.totals)
        io_row = dict(protocol="tcp4", operation="read", tcp_bytes=50)
        self.assertIsNone(watch.observe("TCP_IO", "Claude", io_row))
        alert = watch.observe("TCP_IO", "Claude", dict(io_row, operation="write"))
        self.assertIn("50 B", alert)
        session = dashboard_model.Session()
        session.mute("Claude")
        session.record(dict(io_row, event="TCP_IO", operation="write", app="Claude", source="events",
                            time="2027-01-01T01:02:03Z", ip="192.0.2.1", port=443), alert=alert)
        snapshot = session.snapshot()
        self.assertEqual(snapshot["badges"], 1)
        self.assertIn("50 B", snapshot["alerts"][0].lines[0])

    def test_receive_only_gap_matches_sent_totals_on_both_adapters(self):
        for sampled in (False, True):
            with self.subTest(sampled=sampled):
                watch = UploadWatch(100)
                alerts, transfers = [], []
                def emit(kind, app, detail, **fields):
                    if kind == "TRANSFER":
                        transfers.append(fields)
                    if watch.observe(kind, app, fields):
                        alerts.append(watch.totals[app])
                monitor = harnesswatch.Monitor(emit)
                tracker = SampledFlows(monitor) if sampled else Flows(monitor)
                for seq, (rx, tx) in enumerate(((20, 500), (None, 570), (25, 600), (27, 605)), 1):
                    if sampled:
                        tracker.begin()
                        tracker.observe("time", "Amp", 10, "tcp6", 1234,
                                        ("2606:4700:4700::1111", 443), rx, tx, "cli")
                        tracker.complete()
                    else:
                        tracker.accept(dict(kind="flow", id=1, at=seq, seq=seq, initial=False,
                                            proto="TCP", ip="1.1.1.1", port=443, local=1234,
                                            rx=rx, tx=tx, state="Established", attempts=1, established=1,
                                            owner=dict(app="Amp", process=10, parent=1, image="image",
                                                       component="cli", version="unknown")))
                self.assertEqual(alerts, [100])
                self.assertEqual(watch.totals, {"Amp": 105})
                self.assertEqual(watch.totals, monitor.traffic)
                self.assertEqual([t.get("receive_only_gap") for t in transfers], [True, True, None])
                self.assertEqual([t["discontinuity"] for t in transfers], [True, True, False])

    def test_receive_gap_rejects_resets_and_inconsistent_claims(self):
        from flows import mark_receive_gap
        fields = {}
        mark_receive_gap(fields, 25, 0, 100)
        mark_receive_gap(fields, 25, None, None)
        self.assertFalse(fields)
        watch = UploadWatch(10)
        old = dict(protocol="tcp4", discontinuity=True, sent_delta=50, received_delta=None)
        self.assertIsNone(watch.observe("TRANSFER", "Amp", old))
        claim = dict(old, receive_only_gap=True)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad"
            for changes in (dict(sent_delta=None), dict(sent_delta=True), dict(sent_delta=2**64),
                            dict(received_delta=10), dict(discontinuity=False), dict(receive_only_gap=1),
                            dict(protocol="udp4"), dict(counter_scope="socket"), dict(next_flow=1),
                            dict(destination_known=False), dict(event="TCP_IO")):
                row = dict(claim, event="TRANSFER")
                row.update(changes)
                self.assertIsNone(watch.observe(row["event"], "Amp", row))
                path.write_text(json.dumps(row))
                with self.assertRaisesRegex(ValueError, "receive-only"):
                    list(reports.read(path))
        self.assertFalse(watch.totals)

    def test_invalid_thresholds_and_incompatible_modes(self):
        for value in (0, -1, True, 2**63):
            with self.assertRaises(ValueError):
                UploadWatch(value)
        for args in (["0"], ["-9"], ["1", "--scan"], ["1", "--replay", "private"],
                     ["1", "--review", "file", "--share", "share"]):
            with patch.object(sys, "argv", ["hw", "--upload-alert", *args]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    harnesswatch.main()

    def test_review_only_counts_associated_growth(self):
        header = dict(schema=1, collector=reports.COLLECTOR, source="events", session="session",
                      time="2027-01-01T00:00:00Z", event="STATUS", app="Monitor",
                      capabilities="events-1", journal="row")
        first = dict(header, event="FIRST", event_id=2, app="Amp", protocol="tcp4",
                     ip="192.0.2.1", port=443, flow=1, first_sent=59)
        delta = dict(first, event="TRANSFER", event_id=3, sent_delta=10, received_delta=0)
        rows = [dict(header, event_id=1, coverage={"collector": {"status": "verified"}}), first, delta,
                dict(delta, event_id=4, flow=99, sent_delta=400),
                dict(delta, event_id=5, sent_delta=5, received_delta=None, discontinuity=True),
                dict(delta, event_id=6, sent_delta=3, received_delta=None, discontinuity=True,
                     receive_only_gap=True),
                dict(header, event_id=7, journal="end")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "journal"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            out = io.StringIO()
            with patch.object(sys, "argv", ["hw", "--upload-alert", "10", "--review", str(path)]), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(harnesswatch.main(), 0)
            self.assertIn("TCP upload threshold reached · 10 B", out.getvalue())
            self.assertIn("Amp · 13 B measured", out.getvalue())
