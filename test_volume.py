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
                dict(header, event_id=5, journal="end")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "journal"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            out = io.StringIO()
            with patch.object(sys, "argv", ["hw", "--upload-alert", "10", "--review", str(path)]), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(harnesswatch.main(), 0)
            self.assertIn("TCP upload threshold reached · 10 B", out.getvalue())
