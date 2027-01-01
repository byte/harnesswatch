from unittest import TestCase
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dashboard
from dashboard_model import Session


class InboxTests(TestCase):
    def setUp(self):
        self.session = Session()
        self.first = dict(source="events", time="2026-12-31T23:00:00Z", event="FIRST", app="Amp",
                          protocol="tcp4", ip="192.0.2.1", port=443, flow=5, first_sent=4,
                          subject=dict(component="cli", confidence="inferred"), detail="private canary")

    def test_repeat_after_acknowledgement_starts_new_unread_group(self):
        row = dict(self.first, event="DECISION", outcome="blocked")
        self.session.mute("Amp")
        with patch("inbox.time.monotonic", return_value=10):
            self.session.record(row)
            self.session.acknowledge(1)
            self.assertEqual(self.session.snapshot()["badges"], 0)
            self.session.record(row)
            self.session.record(row)
        snap = self.session.snapshot()
        self.assertEqual(snap["badges"], 1)
        self.assertEqual([(a.number, a.count) for a in snap["alerts"]], [(2, 2), (1, 1)])

    def test_group_boundary_and_details(self):
        with patch("inbox.time.monotonic", side_effect=[10, 39.99, 40]):
            for flow in range(3):
                self.session.record(dict(self.first, flow=flow), True)
        latest, original = self.session.snapshot()["alerts"]
        self.assertEqual((latest.count, original.count), (1, 2))
        self.assertEqual(latest.target, ("Connections", ("Amp", "192.0.2.1", 443, "tcp4")))
        self.assertIn("all observed owners", " ".join(dashboard.alert_text(original)))
        details = " ".join(dashboard.alert_text(original))
        for label in ("#0", "#1", "192.0.2.1:443", "inferred", "delivery unknown", "Observe only"):
            self.assertIn(label, details)
        self.assertNotIn("canary", details)

    def test_alert_reports_retained_totals_for_exact_harness_and_endpoint_only(self):
        self.session.record(self.first, True)
        alert, = self.session.snapshot()["alerts"]
        self.session.record(dict(self.first, app="Claude", first_sent=999), True)
        self.session.record(dict(self.first, port=444, flow=6, first_sent=999), True)
        self.session.record(dict(self.first, protocol="udp4", flow=7, first_sent=999), True)
        self.session.record(dict(self.first, flow=8, first_sent=10,
                                 subject=dict(component="other")), True)
        self.session.record(dict(self.first, event="TRANSFER", sent_delta=19, received_delta=3))
        peers = {p.key: p for p in self.session.snapshot()["peers"]}
        details = " ".join(dashboard.alert_text(alert, peers))
        for value in ("At first detection", "All Amp owners", "2 observed flows", "↑ 19 B",
                      "↓ 3 B", "First readings   Sent 14 B"):
            self.assertIn(value, details)
        self.assertNotIn("999", details)
        del peers[alert.target[1]]
        self.assertIn("no longer retained", " ".join(dashboard.alert_text(alert, peers)))

    def test_later_linux_writes_are_visible_without_claiming_delivery(self):
        self.session.record(dict(self.first, event="TARGET", first_sent=None), True)
        self.session.record(dict(self.first, event="TCP_IO", first_sent=None, flow=None,
                                 operation="write", tcp_bytes=42), True)
        data = self.session.snapshot()
        alert, = data["alerts"]
        text = " ".join(dashboard.alert_text(alert, {p.key: p for p in data["peers"]}))
        self.assertEqual(alert.count, 2)
        self.assertIn("Prior transfer unknown", text)
        self.assertIn("Written 42 B", text)
        self.assertIn("Delivery unknown", text)
        self.assertNotIn("First readings", text)

    def test_recipient_change_cannot_reuse_an_earlier_label(self):
        self.session.record(dict(self.first, destination=dict(service="API", recipient="One")), True)
        self.session.record(dict(self.first, destination=dict(service="API", recipient="Two")), True)
        self.session.record(self.first, True)
        expired, second, first = self.session.snapshot()["alerts"]
        for group, value in ((first, "One"), (second, "Two"), (expired, "unknown")):
            self.assertIn("Possible recipient   " + value, " ".join(group.lines))
        self.assertNotIn("API", " ".join(expired.lines))

    def test_function_filters_and_alerts_preserve_shared_scope(self):
        for flow, hint in enumerate(("Updater", "private canary"), 1):
            subject = dict(component="shared-host", role="shared", function=hint, process=1)
            self.session.record(dict(self.first, app="Codex", flow=flow, subject=subject), True)
        snap = self.session.snapshot(True)
        self.assertEqual([g.options()[1] for g in snap["groups"].values()],
                         ["Updater (shared-host)", "shared-host"])
        self.assertEqual(len(snap["alerts"]), 2)
        output = " ".join(" ".join(dashboard.alert_text(alert)) for alert in snap["alerts"])
        self.assertIn("Updater (shared-host)", output)
        self.assertNotIn("private canary", output)

    def test_quiet_destination_does_not_silence_other_warnings_or_spend_rate_limit(self):
        row = dict(self.first, version_context=dict(state="Version transition", previous="1",
                                                    current="2", categories=[]))
        self.session.record(row, True, quiet=True, alert="Volume")
        for port in (1, 2, 3):
            self.session.record(dict(self.first, port=port), True)
        for outcome in ("permitted", "blocked"):
            self.session.record(dict(self.first, event="DECISION", outcome=outcome), quiet=True)
        alerts = self.session.snapshot()["alerts"]
        self.assertTrue(any(not a.badge and a.reason.startswith("New destination") for a in alerts))
        self.assertTrue(all(a.badge for a in alerts if a.important or a.reason.startswith("Version")))
        self.assertEqual(sum(a.badge and not a.important for a in alerts), 3)
        for outcome in ("permitted", "blocked"):
            session = Session()
            session.record(dict(self.first, event="DECISION", outcome=outcome), quiet=True)
            self.assertEqual(session.snapshot()["badges"], 1)

    def test_info_rate_limit_and_mute_do_not_drop_groups(self):
        with patch("inbox.time.monotonic", side_effect=[0, 1, 2, 3, 60, 61, 62]):
            for port in range(1, 6):
                self.session.record(dict(self.first, port=port), True)
            self.assertEqual(self.session.snapshot()["badges"], 4)
            self.session.mute("Amp")
            self.session.record(dict(self.first, port=6), True)
            self.assertEqual(self.session.snapshot()["badges"], 4)
            self.session.record(dict(self.first, event="DECISION", outcome="blocked"))
        snap = self.session.snapshot()
        self.assertEqual(len(snap["alerts"]), 7)
        self.assertEqual(snap["badges"], 5)
        self.session.acknowledge(5)
        self.assertEqual(self.session.snapshot()["badges"], 1)
        self.assertEqual(len(snap["peers"]), 7)
        self.assertFalse(self.session.stop.is_set())
        with self.assertRaises(ValueError):
            self.session.mute("Monitor")

    def test_history_silent_and_sensitive_title_redacted(self):
        row = dict(source="events", time=self.first["time"], app="Claude", event="HISTORY",
                   signal="sift-cache", detail="canary", local_title="canary", entries=4,
                   field_summary=dict(categories=[], names=[], title_state="sensitive", empty=0, unmapped=0))
        self.session.record(row)
        self.assertFalse(self.session.snapshot()["alerts"])
        self.session.mute("Claude")
        self.session.record(dict(row, event="CACHE"))
        alert, = self.session.snapshot()["alerts"]
        self.assertTrue(alert.badge)
        self.assertEqual(alert.count, 4)
        self.assertEqual(alert.target[0], "Evidence")
        self.assertEqual(alert.target[1][:2], ("Claude", "New record"))
        self.assertNotIn("127.0.0.1", repr(alert.target))
        self.assertNotIn("totals", " ".join(dashboard.alert_text(alert, {})))
        self.assertNotIn("canary", repr(alert))

    def test_evidence_jump_requires_exact_redacted_origin_and_summary(self):
        row = dict(source="events", time=self.first["time"], app="OpenCode",
                   event="LOG", signal="share-sync", detail="private canary")
        self.session.record(dict(row, event="HISTORY"))
        self.session.record(row)
        self.session.record(dict(row, signal="share-create"))
        snap = self.session.snapshot()
        alert = snap["alerts"][-1]
        panel = Mock(view="Inbox", snapshot=snap)
        panel.grouped.return_value = False
        panel.table.selection.return_value = ("alert",)
        panel.details = {"alert": (alert.number, None)}
        def switch(view):
            self.assertEqual(view, "Evidence")
            panel.details = {str(i): ((s.app, s.origin, s.summary), None)
                             for i, s in enumerate(snap["signals"])}
        panel.switch.side_effect = switch
        panel.select_row = dashboard.Dashboard.select_row.__get__(panel)
        dashboard.Dashboard.drill_down(panel, SimpleNamespace(num=None))
        panel.table.selection_set.assert_called_once_with("1")
        self.assertEqual(panel.app, "OpenCode")
        panel.details = {"alert": (alert.number, None)}
        snap["signals"].pop(1)
        dashboard.Dashboard.drill_down(panel, SimpleNamespace(num=None))
        panel.switch.assert_called_once()
        panel.note.configure.assert_called_once()
        self.session.record(dict(self.first, event="GAP"))
        self.assertEqual(self.session.snapshot()["alerts"][0].target, ("Coverage", ()))

    def test_group_caps_and_coverage_priority(self):
        with patch("inbox.MAX_GROUPS", 2):
            for port in range(1, 4):
                self.session.record(dict(self.first, port=port), True)
            for _ in range(30):
                self.session.record(dict(self.first, event="GAP", detail="Missing data"))
        snap = self.session.snapshot()
        self.assertEqual(len(self.session.inbox.latest), 2)
        self.assertEqual(snap["evicted"], 2)
        alert = snap["alerts"][0]
        self.assertTrue(alert.important)
        self.assertEqual(alert.count, 30)
        self.assertEqual(len(alert.recent), 20)
