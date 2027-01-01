from collections import Counter
from unittest import TestCase
from unittest.mock import patch

import activity
import engine
from dashboard_model import Session


class HistoryTests(TestCase):
    def setUp(self):
        self.watch = Session()
        self.row = dict(source="events", time="2026-12-31T22:00:00Z", app="Claude", event="FIRST",
                        ip="127.0.0.1", port=5000, protocol="tcp4", first_sent=500, flow=7,
                        subject={"version": "4.2"}, detail="private canary")

    def bins(self, app=None):
        return activity.series(self.watch.history_snapshot(), app, 1, 60)[2]

    def test_explicit_start_and_clear(self):
        self.watch.record(self.row)
        self.assertIsNone(self.watch.history)
        self.watch.begin_history()
        self.assertFalse(any(self.bins()))
        self.watch.record(dict(self.row, event="TRANSFER", sent_delta=40))
        self.watch.record(dict(self.row, app="Codex"))
        self.assertEqual(sum(b["sent"] for b in self.bins("Claude") if b), 40)
        codex = next(b for b in self.bins("Codex") if b)
        self.assertIsNone(codex["sent"])
        self.assertEqual(codex["rows"][0].version, "4.2")
        self.assertNotIn("canary", repr(codex))
        self.watch.clear_history("Claude")
        self.assertFalse(any(self.bins("Claude")))
        self.assertTrue(any(self.bins("Codex")))
        self.watch.end_history()
        self.assertIsNone(self.watch.history)
        self.assertFalse(self.watch.stop.is_set())

    def test_transfer_labels_follow_each_flow_even_when_owners_overlap(self):
        self.watch.begin_history()
        with patch("activity.time.monotonic", return_value=500) as clock:
            for flow, version, service in ((1, "1.0", "One"), (2, "2.0", "Two")):
                self.watch.record(dict(self.row, flow=flow, subject={"process": flow, "version": version},
                                       destination={"service": service}))
            clock.return_value += 1
            for flow in (2, 1):
                self.watch.record(dict(source="events", time=self.row["time"], app="Claude",
                                       event="TRANSFER", flow=flow, sent_delta=10 * flow))
            top = Counter()
            _, _, bins = activity.series(self.watch.history_snapshot(), None, 1, 60, top=top)
            self.assertEqual(top, {"One": 10, "Two": 20})
            self.assertEqual(bins[-2]["versions"], [("Claude", "1.0"), ("Claude", "2.0")])
            self.assertNotIn("versions", bins[-1])
            self.assertEqual([r.version for r in bins[-1]["rows"]], ["2.0", "1.0"])

    def test_reader_resets_and_zero_interrupted_clear_flow_links(self):
        class Monitor:
            def send(_, event, app, detail, **fields):
                self.watch.record(dict(self.row, event=event, app=app, detail=detail, **fields))

        intervals = engine.EventIntervals(Monitor())
        for fields in ({"lost_rows": 2}, {"heartbeat_age_ms": 6000}, {"interrupted": 0}):
            self.watch.record(self.row)
            self.assertTrue(self.watch.flows)
            if "interrupted" in fields:
                Monitor().send("GAP", "Monitor", "reset", **fields)
            else:
                intervals.reset("reader gap", **fields)
            self.assertFalse(self.watch.flows)

    def test_late_heartbeat_preserves_open_flow_and_later_activity(self):
        self.watch.begin_history()
        with patch("activity.time.monotonic", return_value=500) as clock:
            self.watch.record(self.row)
            self.watch.record(dict(self.row, event="TRANSFER", sent_delta=50))
            clock.return_value += 1
            self.watch.record(dict(self.row, event="GAP", app="Monitor", interval=1,
                                   missing_flows=None, heartbeat_age_ms=6000))
            clock.return_value += 1
            self.watch.record(dict(self.row, event="TRANSFER", sent_delta=1_000_000))
            self.assertEqual(self.watch.snapshot()["peers"][0].sent, 1_000_050)
            self.assertEqual(self.bins("Claude")[-1]["sent"], 1_000_000)
            self.assertEqual(self.watch.status()["gaps"], 1)

    def test_evidence_gap_keeps_same_second_network_data_and_visible_warning(self):
        self.watch.begin_history()
        with patch("activity.time.monotonic", return_value=500):
            self.watch.record(self.row)
            self.watch.record(dict(self.row, event="TRANSFER", sent_delta=42))
            self.watch.record(dict(self.row, app="Monitor", event="GAP", gap_scope="evidence",
                                   skipped_bytes=100, log_app="Claude"))
            self.assertEqual(self.bins("Claude")[-1]["sent"], 42)
            state = self.watch.status()
            self.assertEqual((state["state"], state["gaps"], state["evidence_gaps"]), ("Degraded", 1, 1))
            self.assertEqual(self.watch.snapshot()["partial_logs"], {"Claude"})
            self.assertEqual(self.watch.snapshot()["alerts"][0].reason, "Coverage gap")
            self.watch.record(dict(self.row, event="GAP"))
            self.assertEqual(self.watch.status()["gaps"], 2)
            self.assertEqual(self.watch.status()["evidence_gaps"], 1)
            self.assertFalse(self.bins("Claude")[-1].get("sent"))

    def test_healthy_seconds_count_once_even_when_a_bar_also_contains_a_gap(self):
        self.watch.begin_history()
        with patch("activity.time.monotonic", return_value=500) as clock:
            self.watch.record(self.row)
            for i in range(3):
                clock.return_value += 1
                self.watch.record(dict(self.row, event="TRANSFER", sent_delta=20, discontinuity=i == 2))
                if i == 1:
                    self.watch.record(dict(self.row, event="GAP"))
            for width in (1, 10, 60):
                top = Counter()
                _, _, bins = activity.series(self.watch.history_snapshot(), None, 1, width, top=top)
                self.assertEqual(sum(b.get("sent") or 0 for b in bins), 20)
                self.assertEqual(top, {"127.0.0.1:5000": 20})
                self.assertTrue(bins[-1]["partial"])

    def test_os_blocks_and_udp_attempts_never_add_bytes(self):
        self.watch.begin_history()
        self.watch.record(dict(self.row, event="DECISION", outcome="blocked"))
        self.watch.record(dict(self.row, event="TARGET", protocol="udp4", udp_attempted_bytes=100))
        bins = [b for b in self.bins() if b]
        self.assertEqual(sum(b["blocks"] or 0 for b in bins), 1)
        self.assertTrue(all(b["sent"] is None for b in bins))

    def test_bucket_limit_rotation_and_frozen_end(self):
        self.watch.begin_history()
        with patch("activity.MAX_BUCKETS", 2), patch("activity.time.monotonic", return_value=500) as clock:
            for port in range(1, 4):
                self.watch.record(dict(self.row, port=port))
            self.assertEqual(self.watch.history_snapshot()[2], 1)
            clock.return_value += activity.MAX_SECONDS
            self.assertEqual(self.watch.history_snapshot()[1], ())
            self.watch.record(self.row)
            self.watch.finish(0)
            clock.return_value += 1800
            self.assertTrue(any(self.bins()))
            for minutes in (0, -1, 10081):
                with self.assertRaises(ValueError):
                    activity.series(self.watch.history_snapshot(), None, minutes, 30)

    def test_gaps_and_drilldown(self):
        self.watch.begin_history()
        with patch("activity.time.monotonic", return_value=500) as clock:
            self.watch.record(self.row)
            self.watch.record(dict(self.row, event="TRANSFER", sent_delta=5, received_delta=0))
            clock.return_value = 502
            self.watch.record(dict(self.row, event="GAP", detail="interruption"))
            clock.return_value = 503
            self.watch.record(dict(self.row, event="TCP_IO", operation="read", tcp_bytes=310))
            bins = self.bins()
            self.assertEqual((bins[-4]["sent"], bins[-4]["flows"]), (5, 1))
            self.assertEqual(bins[-4]["rows"][0].recent, (7,))
            self.assertFalse(bins[-3])
            self.assertTrue(bins[-2]["partial"])
            self.assertEqual(bins[-1]["received"], 310)
            self.assertIsNone(bins[-1]["blocks"])
            self.assertIsNone(bins[-1]["sent"])
