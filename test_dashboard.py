import contextlib
import io
import sys
import unittest
from unittest.mock import patch

import dashboard
import dashboard_model as model
import harnesswatch as hw


class DesktopTests(unittest.TestCase):
    def setUp(self):
        self.session = model.Session()

    def send(self, kind, app="OpenCode", **values):
        row = dict(app=app, source="events", event=kind, time="2026-12-31T12:34:56Z",
                   detail="Private canary", **values)
        self.session.record(row)

    def first(self, flow=1, port=443, proto="tcp4", **values):
        self.send("FIRST", ip="127.0.0.1", port=port, protocol=proto, flow=flow, **values)

    def peer(self):
        peer, = self.session.snapshot()["peers"]
        return peer

    def test_reading_summary_retains_health_and_marks_truncation(self):
        title, body = dashboard.reading_summary("Evidence", "Live · events", "3 gaps",
                                                ["Title risk (redacted)", "x"*1000])
        self.assertIn("Live · events", title)
        self.assertTrue(body.startswith("3 gaps\nTitle risk (redacted)"))
        self.assertTrue(body.endswith("More in the inspector."))
        self.assertLess(len(body), 700)
        title, body = dashboard.reading_summary("Coverage", "Unavailable", "Check permissions",
                                                [], "Waiting for the collector")
        self.assertIn("Unavailable", title)
        self.assertIn("Check permissions", body)
        self.assertIn("Waiting for the collector", body)

    def test_attachment_needs_coverage_and_fresh_heartbeat(self):
        self.send("STATUS", coverage={"collector": {"status": "verified"}})
        self.assertEqual(self.session.status()["state"], "Starting")
        with patch("dashboard_model.time.monotonic", side_effect=[10, 10, 16]):
            self.session.pulse()
            self.assertEqual(self.session.status()["state"], "Live")
            self.assertEqual(self.session.status()["state"], "Degraded")
        self.session.stop.set()
        self.session.finish(0)
        self.assertEqual(self.session.status()["state"], "Paused")
        self.assertFalse(self.session.status()["stale"])
        self.assertTrue(self.session.status()["ended"])

    def test_unverified_owner_badges_separate_candidates_and_reasons(self):
        for hint, reason in (("Amp", "no-snapshot"), ("Amp", "no-snapshot"),
                             ("Amp", "uncorroborated"), ("OpenCode", "no-snapshot")):
            self.send("UNVERIFIED", "Monitor", subject={"candidate": hint}, owner_gap=reason)
        alerts = self.session.snapshot()["alerts"]
        self.assertEqual([a.count for a in alerts], [1, 1, 2])
        self.assertIn("OpenCode", alerts[0].lines[0])
        self.assertIn("No recent matching CLI image", alerts[1].lines[1])
        self.assertTrue(all(a.important and a.app == "Monitor" and a.target == ("Coverage", ()) for a in alerts))
        self.assertFalse(self.session.snapshot()["peers"])

    def test_empty_connections_explains_uncertainty_without_assigning_a_peer(self):
        def message(app="OpenCode", grouped=False):
            return dashboard.empty_connections(app, self.session.snapshot(grouped), grouped)
        self.assertIn("unseen", message())
        self.send("HISTORY", signal="share-sync", entries=2)
        self.send("UNKNOWN", protocol="udp6", flow=3, first_sent=5, first_received=None)
        for candidate in ("OpenCode", "OpenCode", "PRIVATE"):
            self.send("UNVERIFIED", "Monitor", subject={"candidate": candidate})
        text = message()
        self.assertIn("cannot confirm delivery", text)
        self.assertIn("UDP sockets", text)
        self.assertIn("Unverified name matches · 2", text)
        self.assertIn("notices · 3", message(dashboard.ALL))
        self.assertNotIn("PRIVATE", repr(self.session.snapshot()["owner_hints"]))
        self.assertIn("unseen", message("Claude"))
        self.assertFalse(self.session.snapshot()["peers"])
        self.first()
        self.assertIn("filters", message())
        self.assertIn("filters", message(grouped=True))
        self.assertIn("unseen", message("Claude", True))

    def test_empty_connections_separates_binding_peaks_and_group_retention(self):
        self.session.bindings["OpenCode", "udp4"] = (0, 0)
        self.assertNotIn("UDP", dashboard.empty_connections("OpenCode", self.session.snapshot(), False))
        self.session.bindings["OpenCode", "udp4"] = (0, 3)
        with patch.object(model, "MAX_PEERS", 1):
            self.first()
            self.send("FIRST", "Claude", ip="127.0.0.1", port=80, protocol="tcp4", flow=2)
        data = self.session.snapshot(True)
        self.assertIn("UDP", dashboard.empty_connections("OpenCode", data, False))
        self.assertIn("filters", dashboard.empty_connections("OpenCode", data, True))

    def test_gap_clears_interrupted_flows(self):
        self.first()
        self.send("GAP", interrupted=1)
        self.send("TRANSFER", flow=1, sent_delta=15)
        self.send("UNKNOWN")
        self.assertIsNone(self.peer().sent)
        self.assertEqual(self.session.status()["state"], "Degraded")
        self.assertEqual(self.session.status()["unresolved"], 1)
        self.session.finish(1)
        self.assertEqual(self.session.status()["state"], "Unavailable")

    def test_growth_separate_from_inventory_and_end(self):
        self.first(first_sent=25, first_received=0, initial_inventory=True, changes=["version changed"])
        prior = self.peer()
        self.send("TRANSFER", flow=1, sent_delta=75, received_delta=0)
        self.send("END", flow=1)
        self.send("TRANSFER", flow=1, sent_delta=9)
        self.first(2, first_sent=0)
        peer = self.peer()
        self.assertEqual((peer.flows, peer.initial_sent, peer.sent, peer.received), (2, 25, 75, 0))
        self.assertEqual(peer.changes, ("version changed",))
        self.assertEqual(prior.events, 1)
        self.assertEqual(model.size(prior.sent), "—")
        self.assertIn("25 B", " ".join(dashboard.peer_text(peer)))
        self.assertEqual(model.size(0), "0 B")

    def groups(self):
        return list(self.session.snapshot(True)["groups"].values())

    def test_process_groups_keep_interleaved_flow_bytes_and_parent_evidence(self):
        owner = dict(process=4, role="socket-owner", component="cli", confidence="inferred",
                     parents=["Claude", "Amp"], parent=3)
        self.first(1, interval=2, subject=owner, first_sent=7, destination={"purpose": "Model"})
        self.first(2, interval=2, subject=dict(process=5, role="shared"), first_sent=11)
        initial = self.groups()
        self.send("CONNECTED", flow=1)
        self.send("TRANSFER", flow=2, sent_delta=8)
        self.send("TRANSFER", flow=1, sent_delta=3)
        self.send("END", flow=1)
        shared, cli = self.groups()
        self.assertEqual((self.peer().sent, shared.sent, cli.sent, cli.initial_sent), (11, 8, 3, 7))
        self.assertIsNone(initial[0].sent)
        self.assertEqual(cli.options(), ("2/P4", "cli", "inferred", "Model"))
        self.assertTrue(cli.matches(cli.options(), "Connected", cli.observed_at, False))
        self.assertFalse(cli.matches(cli.options(), "Connected", cli.observed_at + 1, False))
        self.assertFalse(shared.matches(cli.options(), None, 0, False))
        self.assertFalse(cli.matches(cli.options(), "blocked", 0, False))
        self.assertFalse(cli.matches(cli.options(), None, 0, True))
        lines = " ".join(dashboard.peer_text(cli))
        self.assertIn("Amp → Claude P3 → OpenCode 2/P4 → 127.0.0.1:443", lines)
        self.assertNotIn("Private canary", lines)
        self.assertIn("initiating client is unknown", " ".join(dashboard.peer_text(shared)))
        self.assertFalse(self.session.snapshot()["groups"])

    def test_process_interval_version_and_decisions(self):
        owner = dict(process=1, component="bundle")
        self.first(1, interval=1, subject=owner)
        self.send("GAP", interrupted=1)
        self.send("TRANSFER", flow=1, sent_delta=100)
        self.first(2, interval=2, subject=owner, version_context={
            "previous": "2", "current": "3", "state": "Version transition", "categories": []})
        old, new = self.groups()
        self.assertIsNone(old.sent)
        self.assertTrue(new.matches([None] * 4, "Unknown", 0, True))
        for result in ("blocked", "permitted"):
            self.send("DECISION", ip="127.0.0.1", port=443, protocol="tcp4",
                      subject=owner, interval=2, outcome=result)
        self.assertEqual([g.outcomes for g in self.groups()[2:]], [("blocked",), ("permitted",)])

    def test_evicted_group_cannot_collect_bytes_from_an_old_flow(self):
        with patch.object(model, "MAX_GROUPS", 1):
            for flow, token in enumerate((1, 2, 1), 1):
                self.first(flow, interval=1, subject={"process": token})
            self.send("TRANSFER", flow=1, sent_delta=123)
            self.send("TRANSFER", flow=3, sent_delta=5)
            self.assertEqual(self.groups()[0].sent, 5)
            self.assertEqual(self.peer().sent, 128)
            self.assertEqual(self.session.snapshot()["group_omissions"], 2)

    def test_udp_measurements_never_attached_to_a_peer(self):
        self.first(proto="udp4", first_sent=200)
        self.send("TRANSFER", flow=1, protocol="udp4", sent_delta=80)
        self.send("TRANSFER", next_flow=1, sent_delta=60, destination_known=False)
        self.send("TARGET", ip="127.0.0.1", port=443, protocol="udp4", udp_attempted_bytes=3)
        peer = self.peer()
        self.assertEqual((peer.initial_sent, peer.sent, peer.attempted), (None, None, 3))
        self.assertEqual(self.session.snapshot()["unassigned"], {"OpenCode": 2})

    def test_binding_counts_are_separate_from_flows_and_preserve_access_gaps(self):
        def sample(rows, state="sampled", collector="sampled"):
            self.session.record(dict(source="sampled", event="STATUS", app="Monitor", udp_bindings=rows,
                                     coverage={"collector": {"status": collector},
                                               "udp4-bindings": {"status": state},
                                               "udp6-bindings": {"status": "sampled"}}))
            return list(dashboard.binding_rows(self.session.snapshot()))

        self.assertFalse(sample([]))
        original = sample([["OpenCode", "udp4", 12]])
        recorded = self.session.snapshot()
        self.assertIn("Last matched 12", original[0][1][2])
        denied = sample([], "permission denied")
        self.assertEqual(denied[0][1][1], "permission denied")
        self.assertIn("Count unavailable", denied[0][1][2])
        self.assertIn("Peak 12", denied[0][1][2])
        self.assertIn("No match reported", sample([])[0][1][2])
        self.assertIn("Count unavailable", sample([["OpenCode", "udp4", 2]],
                                                  collector="unavailable")[0][1][2])
        resumed = sample([["OpenCode", "udp4", 3], ["shared ChatGPT host", "udp6", 5]])
        self.assertIn("Last matched 3", resumed[0][1][2])
        self.assertIn("Peak 12", resumed[0][1][2])
        self.assertIn("initiating client is unknown", " ".join(resumed[1][3]()))
        self.assertEqual(recorded["bindings"], {("OpenCode", "udp4"): (12, 12)})
        with self.assertRaises(ValueError):
            sample([["OpenCode", "udp4", 9], ["CANARY", "udp6", 1]])
        snap = self.session.snapshot()
        self.assertEqual(snap["bindings"]["OpenCode", "udp4"], (3, 12))
        self.assertFalse(snap["peers"] or snap["alerts"] or snap["udp"])
        self.assertNotIn("CANARY", repr(snap))

    def test_no_udp_counter_display_without_a_measurement(self):
        self.first(proto="udp4", first_sent=None, first_received=None)
        self.assertFalse(self.session.snapshot()["udp"])
        self.send("TRANSFER", protocol="udp4", flow=1, sent_delta=0, received_delta=2)
        totals = self.session.snapshot()["udp"]["OpenCode", False]
        self.assertEqual(totals["sent_growth"], 0)
        self.assertEqual(totals["incomplete_counter_observations"], 1)

    def test_udp_coverage_and_inbox_keep_addressless_bytes_separate(self):
        self.first(proto="udp4", first_sent=400, first_received=0)
        self.send("TRANSFER", protocol="udp4", next_flow=2, sent_delta=333, received_delta=0)
        self.send("UNKNOWN", protocol="udp6", flow=3, first_sent=5, first_received=None)
        before = self.session.snapshot()
        self.send("TRANSFER", protocol="udp6", flow=3, socket_peer_missing=True,
                  sent_delta=18, received_delta=0, destination_known=False)
        self.send("UNKNOWN", "Claude", protocol="udp6", flow=4, first_sent=888, first_received=0)
        self.send("DECISION", protocol="udp4", outcome="blocked", ip="127.0.0.1", port=443)
        self.send("TARGET", protocol="udp4", udp_attempted_bytes=123, ip="127.0.0.1", port=443)
        data = self.session.snapshot()
        self.assertEqual(len(data["udp"]), 3)
        self.assertIsNone(before["udp"]["OpenCode", True]["sent_growth"])
        self.assertEqual(data["udp"]["OpenCode", False]["sent_growth"], 333)
        self.assertIsNone(self.peer().sent)
        alert, = [a for a in data["alerts"] if a.reason == "Unknown destination" and a.app == "OpenCode"]
        self.assertEqual(alert.target, ("Coverage", ("udp", "OpenCode", True)))
        output = " ".join(dashboard.alert_text(alert, udp=data["udp"]))
        for label in ("First readings   Sent 5 B", "Observed growth   Sent 18 B", "Received 0 B",
                      "Peer unavailable", "Local traffic is possible"):
            self.assertIn(label, output)
        for other in ("127.0.0.1", "400 B", "333 B", "888 B", "123 B", "canary"):
            self.assertNotIn(other, output)

    def test_cgroup_move_splits_process_view_only(self):
        for token in (4, 8, 4, None):
            self.send("TCP_IO", ip="127.0.0.1", port=443, protocol="tcp4", interval=2,
                      subject={"process": 5, "cgroup_token": token}, operation="write", tcp_bytes=3)
        self.assertEqual(self.peer().sent, 12)
        self.assertEqual([(g.process_label, g.sent) for g in self.groups()],
                         [("2/P5/G8", 3), ("2/P5/G4", 6), ("2/P5/G?", 3)])
        text = " ".join(dashboard.peer_text(self.groups()[1]))
        self.assertIn("Linux task cgroup   G4", text)
        self.assertIn("Container identity unknown", text)

    def test_totals_outlast_timeline_without_equating_attempts_and_delivery(self):
        target = dict(ip="127.0.0.1", port=443, protocol="tcp4")
        for i in range(30):
            self.send("TARGET", **target, flow=i + 1)
            if i < 20:
                self.send("CONNECTED", flow=i + 1, tcp_state="established")
            self.send("CLOSED", flow=i + 1, tcp_state="closed")
        self.send("TCP_IO", **target, operation="write", tcp_bytes=40)
        summary = " ".join(dashboard.peer_text(self.peer()))
        for text in ("attempts 30", "established 20", "closed 30", "Written 40 B", "Read —",
                     "Delivery unknown", "Last 24 of 81"):
            self.assertIn(text, summary)
        self.assertNotIn("First readings", summary)
        self.assertNotIn("observed flows", summary)

    def test_udp_attempts_and_partial_lengths(self):
        target = dict(ip="127.0.0.1", port=443, protocol="udp4")
        self.send("TARGET", **target, udp_attempted_bytes=0)
        self.send("TARGET", **target)
        summary = " ".join(dashboard.peer_text(self.peer()))
        self.assertIn("UDP send attempts 2", summary)
        self.assertIn("Sizes known for 1/2", summary)
        self.assertIn("0 B attempted", summary)
        self.assertNotIn("socket peer", summary)
        self.assertIsNone(self.peer().sent)

    def test_decisions_do_not_invent_block_coverage_or_bytes(self):
        target = dict(ip="127.0.0.1", port=443, protocol="tcp4")
        for _ in range(27):
            self.send("DECISION", **target, outcome="permitted")
        before = self.peer()
        self.send("DECISION", **target, outcome="blocked")
        self.assertNotIn("blocked", " ".join(dashboard.peer_text(before)))
        summary = " ".join(dashboard.peer_text(self.peer()))
        for text in ("Windows decisions", "permitted 27", "blocked 1", "Delivery unknown"):
            self.assertIn(text, summary)
        self.assertNotIn("First readings", summary)
        self.assertEqual([(p.permitted, p.blocked) for p in self.groups()], [(27, 0), (0, 1)])

    def test_socket_removal_is_not_a_confirmed_close(self):
        self.first()
        self.send("ATTEMPT", flow=1)
        self.send("END", flow=1, estimated=True)
        summary = " ".join(dashboard.peer_text(self.peer()))
        self.assertIn("attempts 1", summary)
        self.assertIn("First readings", summary)
        self.assertNotIn("closed", summary)
        self.assertNotIn("established", summary)

    def test_portable_targets_keep_distinct_meanings(self):
        target = dict(ip="::1", port=443, protocol="tcp6")
        self.send("TARGET", **target, flow=7)
        self.send("CONNECTED", flow=7, tcp_state="established")
        self.assertEqual(self.peer().activity, "Connected")
        self.send("CLOSED", flow=7, tcp_state="closed")
        self.assertFalse(self.session.flows)
        self.send("TCP_IO", **target, operation="write", tcp_bytes=40)
        self.assertEqual(self.peer().sent, 40)
        self.assertEqual(dashboard.endpoint(self.peer().key), "[::1]:443")
        self.session = model.Session()
        self.send("DECISION", **target, outcome="permitted", subject={"role": "shared"})
        self.assertEqual(self.peer().activity, "OS permitted")
        self.assertIsNone(self.peer().sent)
        self.assertIn("initiating client is unknown", " ".join(dashboard.peer_text(self.peer())))

    def test_sensitive_sift_evidence_has_cache_dates_and_no_raw_values(self):
        record = dict(signal="sift-chrome", entries=2, oldest_file="2026-12-01T01:02:03Z",
                      newest_file="2026-12-02T01:02:03Z", local_title="Private canary",
                      field_summary=dict(title_state="sensitive", unmapped=1, empty=0,
                                         categories=["user ID"], names=["ui"]))
        self.send("HISTORY", "Claude", **record)
        self.send("CACHE", "Claude", **record)
        history, current = self.session.snapshot()["signals"]
        self.assertTrue(history.sensitive)
        self.assertEqual(dashboard.evidence_label(history), "Chrome Default Sift · possible chat title")
        self.assertNotEqual(history.origin, current.origin)
        text = " ".join(dashboard.evidence_text(history))
        for value in ("Chrome Default", "2026-12-01", "2026-12-02", "2026-12-31",
                      "Cache file modification", "possible chat title", "user ID"):
            self.assertIn(value, text)
        self.assertNotIn("canary", repr(history) + text)

    def test_title_field_states_are_visible_without_title_values(self):
        for state, label in (("generic", "generic title"), ("empty", "empty title"),
                             ("absent", "no title field"), (None, "title unknown")):
            fields = dict(title_state=state, unmapped=0, empty=0, categories=[], names=[])
            self.send("HISTORY", "Claude", signal="sift-cache", local_title="Private canary",
                      **({"field_summary": fields} if state else {}))
            signal = self.session.snapshot()["signals"][-1]
            self.assertEqual(dashboard.evidence_label(signal), "Desktop Sift · " + label)
            self.assertFalse(signal.sensitive)
            self.assertNotIn("canary", repr(signal) + str(dashboard.evidence_text(signal)))

    def test_diagnostic_summary_tracks_heartbeat_and_preserves_original_status(self):
        caps = hw.engine.capabilities("sampled", ready=True)
        self.assertEqual(caps["diagnostics"]["status"], "untested")
        self.assertEqual(hw.engine.capabilities("sampled", diagnostics=False)["diagnostics"]["status"],
                         "unavailable")
        self.send("STATUS", coverage=caps)
        checks = hw.diagnostics.Health().snapshot()
        for cell in checks.values():
            cell.update(state="checked", last_attempt_s=0, last_success_s=0)
        self.session.pulse(checks)
        healthy = self.session.snapshot()["coverage"]
        self.assertEqual(healthy["diagnostics"]["status"], "verified")
        self.send("GAP", "Monitor", gap_scope="evidence", log_app="OpenCode", skipped_bytes=1)
        for state, status in [("stale", "unavailable"), ("permission denied", "permission denied")]:
            self.session.pulse({**checks, "Amp log": dict(checks["Amp log"], state=state)})
            cell = self.session.snapshot()["coverage"]["diagnostics"]
            self.assertEqual(cell["status"], status)
            self.assertIn("Amp log " + state, cell["reason"])
            self.assertIn("partial log history", cell["reason"])
        self.session.pulse({"OpenCode log": checks["OpenCode log"]})
        self.assertIn("unqualified", self.session.snapshot()["coverage"]["diagnostics"]["reason"])
        self.assertEqual(healthy["diagnostics"]["status"], "verified")
        self.assertEqual(caps["diagnostics"]["status"], "untested")

    def test_desktop_pulse_updates_checks_without_redrawing_for_age(self):
        monitor = hw.Monitor(lambda *args: None, None, False)
        monitor.desktop = self.session
        from unittest.mock import Mock
        monitor.diagnostic_health = Mock()
        for state, seconds, expected in (("pending", None, 1), ("checked", 1, 2), ("checked", 2, 2),
                                         ("stale", 16, 3), ("unavailable", 17, 4)):
            checks = {"OpenCode log": {"state": state, "last_success_s": seconds}}
            monitor.diagnostic_health.snapshot.return_value = checks
            monitor.pulse()
            self.assertEqual(self.session.status()["revision"], expected)
            self.assertEqual(self.session.snapshot()["checks"], checks)

    def test_network_only_candidates_have_independent_peers_mutes_and_scope(self):
        from types import SimpleNamespace
        args = SimpleNamespace(network_only=False, opencode_log=False)
        for flow, app in enumerate(("Cursor", "Grok"), 1):
            self.first(flow, app=app)
            self.session.mute(app)
            data = self.session.snapshot()
            self.assertIn(app, data["muted"])
            self.assertIn("Network only", dashboard.harness_note(app, data, args))
            self.assertIn("No local checks", dashboard.empty_evidence(app, data, args))
        self.assertEqual({p.key[0] for p in data["peers"]}, {"Cursor", "Grok"})
        self.assertEqual(self.session.quick_snapshot()["muted"], {"Cursor", "Grok"})

    def test_harness_note_separates_local_history_from_new_records(self):
        from types import SimpleNamespace
        args = SimpleNamespace(network_only=False, opencode_log=False)
        self.send("HISTORY", signal="share-sync", entries=5)
        self.send("LOG", signal="share-sync-error", entries=3)
        self.send("LOG", "Claude", signal="finch-worker", entries=9)
        self.send("STATUS", diagnostic_reads={"OpenCode log": {"state": "unavailable"},
                                              "Claude log": {"state": "checked"},
                                              "Chrome Default Claude Sift": {"state": "stale"}})
        data = self.session.snapshot()
        note = dashboard.harness_note("OpenCode", data, args)
        self.assertIn("unavailable", note)
        self.assertIn("3 new, 5 historical", note)
        self.send("GAP", "Monitor", gap_scope="evidence", skipped_bytes=800, log_app="OpenCode")
        partial = self.session.snapshot()
        self.assertIn("Partial log", dashboard.harness_note("OpenCode", partial, args))
        self.assertNotIn("Partial log", dashboard.harness_note("Claude", partial, args))
        self.assertIn("1/2 readable", dashboard.harness_note("Claude", data, args))
        self.assertIn("No local check reported", dashboard.harness_note("Amp", data, args))
        args.opencode_log = True
        self.assertIn("Network only", dashboard.harness_note("Claude", data, args))
        self.assertEqual(dashboard.harness_note("OpenCode", data, args), note)
        args.network_only = True
        self.assertIn("Network only", dashboard.harness_note("OpenCode", data, args))

    def test_opencode_title_generation_is_distinct_from_sift_and_sharing(self):
        self.send("HISTORY", signal="stream-title")
        self.send("LOG", signal="stream-build")
        data = self.session.snapshot()
        self.assertEqual(dashboard.evidence_badge(data["signals"]), "Evidence  2")
        self.assertEqual(len(data["alerts"]), 1)
        self.assertFalse(data["alerts"][0].important)
        self.assertFalse(data["peers"])
        title, build = data["signals"]
        self.assertIn("Title generation", dashboard.evidence_label(title))
        self.assertIn("skill metadata", " ".join(dashboard.evidence_text(build)))
        for signal in data["signals"]:
            self.assertIn("send unverified", signal.summary)

    def test_share_alerts_distinguish_attempts_and_errors_even_when_muted(self):
        self.session.mute("OpenCode")
        self.send("HISTORY", signal="share-create")
        self.assertFalse(self.session.snapshot()["alerts"])
        for key in ("share-remove", "runtime-opencode-prefix", "catalog-fetch-failed"):
            self.send("LOG", signal=key)
        self.assertEqual(self.session.snapshot()["badges"], 0)
        for key, label in (("share-create", "Share attempt"), ("share-sync", "Share sync attempt"),
                           ("share-sync-error", "Share sync failed"), ("share-sync-http-error", "Share sync error")):
            self.send("LOG", signal=key)
            self.send("LOG", signal=key)
            alert = self.session.snapshot()["alerts"][0]
            self.assertTrue(alert.important and alert.badge)
            self.assertEqual(alert.count, 2)
            self.assertIn(label, dashboard.tray.recent([alert]))
            self.assertNotIn("canary", repr(alert))
        data = self.session.snapshot()
        self.assertEqual(data["badges"], 4)
        self.assertIn("Share log", dashboard.evidence_badge(data["signals"]))
        self.send("HISTORY", "Claude", signal="sift-cache",
                  field_summary=dict(title_state="sensitive", unmapped=0, empty=0, categories=[], names=[]))
        self.assertIn("Title + share", dashboard.evidence_badge(self.session.snapshot()["signals"]))

    def test_flag_groups_keep_origin_order_and_exact_filter_keys(self):
        self.send("LOG", signal="share-sync", entries=4)
        self.send("HISTORY", "Claude", signal="sift-chrome", local_title="Private canary",
                  field_summary=dict(title_state="sensitive", unmapped=0, empty=0, categories=[], names=[]))
        self.send("HISTORY", signal="share-sync")
        self.send("LOG", signal="share-remove")
        signals = self.session.snapshot()["signals"]
        ordered = dashboard.priority_evidence(signals)
        self.assertEqual(ordered, [signals[i] for i in (0, 2, 1, 3)])
        hidden = dashboard.hidden_flags(signals, set())
        self.assertEqual([(a, source) for a, source, _ in hidden],
                         [("OpenCode", "New record"), ("OpenCode", "History"), ("Claude", "History")])
        self.assertNotIn("canary", repr(hidden))
        self.assertEqual(dashboard.hidden_flags(signals, {hidden[1]}), [hidden[0], hidden[2]])
        self.assertFalse(dashboard.hidden_flags(signals, set(hidden)))

    def test_evidence_empty_state_discloses_scope_filters_and_partial_reads(self):
        from types import SimpleNamespace
        args = SimpleNamespace(network_only=False, opencode_log=False)
        def empty(app="Claude"):
            return dashboard.empty_evidence(app, self.session.snapshot(), args)
        self.assertIn("No local check", empty())
        self.send("STATUS", diagnostic_reads={"Chrome Default Claude Sift": {"state": "checked"},
                                              "OpenCode log": {"state": "stale"}})
        self.assertIn("No recognized", empty())
        self.assertIn("incomplete", empty(dashboard.ALL))
        self.send("GAP", "Monitor", gap_scope="evidence", skipped_bytes=12, log_app="Claude")
        self.assertIn("incomplete", empty())
        self.send("LOG", signal="share-sync")
        self.assertIn("filters", empty("OpenCode"))
        args.opencode_log = True
        self.assertIn("Only the OpenCode log", empty())
        args.network_only = True
        self.assertIn("off", empty(dashboard.ALL))

    def test_share_evidence_is_not_network_delivery(self):
        self.send("LOG", signal="share-sync", entries=1)
        self.send("LOG", signal="share-sync", entries=2)
        signal, = self.session.snapshot()["signals"]
        self.assertEqual(signal.count, 3)
        self.assertIn("delivery unknown", signal.summary)
        self.assertFalse(self.session.peers)
        with self.assertRaises(ValueError):
            self.send("LOG", "Codex", signal="share-sync")

    def test_bounded_groups_and_history(self):
        with patch.object(model, "MAX_PEERS", 1), patch.object(model, "MAX_FLOWS", 1):
            self.first()
            self.first(2, port=80)
            for _ in range(40):
                self.send("TRANSFER", flow=2, sent_delta=2)
            self.assertEqual(len(self.peer().recent), 24)
            self.assertEqual(self.peer().sent, 80)
            self.assertEqual(self.session.status()["omitted"], 2)
            self.assertEqual(self.session.status()["state"], "Degraded")

    def test_dashboard_rejects_offline_and_title_reveal(self):
        for flags in (["--review", "report"], ["--replay", "file"], ["--scan"], ["--reveal-titles"]):
            with patch.object(sys, "argv", ["hw", "--dashboard", *flags]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as result:
                    hw.main()
                self.assertEqual(result.exception.code, 2)
        with self.assertRaises(ValueError):
            self.session.record(dict(source="replay"))

    def test_no_gui_no_collection(self):
        with patch.object(dashboard, "window", side_effect=ImportError), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(dashboard.run(None, lambda _: self.fail("collector started")), 1)
