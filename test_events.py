import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import engine
import harnesswatch as hw
from flows import Flows


def row(token=1, at=10, tx=10, state="SynSent", initial=False, port=443, proto="TCP"):
    return dict(kind="flow", id=token, seq=token, at=at, state=state, initial=initial,
                owner=dict(app="Amp", image="known-image", version="1.0", process=21,
                           parent=19, component="cli"), local=45100, ip="1.1.1.1",
                attempts=1, established=0, proto=proto, port=port, rx=19, tx=tx)


class EventTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.m = hw.Monitor(lambda k, a, d, **fields: self.events.append((k, fields)))
        self.f = Flows(self.m)

    def kinds(self):
        return [k for k, _ in self.events]

    def test_bundle_labels_never_expand_owner_scope_or_relay_untrusted_names(self):
        for token, (component, function) in enumerate((
                ("shared-host", "Updater"), ("shared-host", "Desktop"),
                ("bundle", "Bundled helper"), ("bundle", "private canary"), ("cli", "Desktop")), 1):
            e = row(token)
            e["owner"].update(component=component, function=function, process=100 + token)
            self.f.accept(e)
        owners = [fields["subject"] for kind, fields in self.events if kind == "FIRST"]
        self.assertEqual([s.get("function") for s in owners], ["Updater", None, "Bundled helper", None, None])
        self.assertEqual(owners[0]["role"], "shared")
        self.assertNotIn("private canary", repr(self.events))

    def test_local_port_requires_explicit_local_scope(self):
        self.f.accept(row())
        self.f.include_local = True
        self.f.accept(row(token=2))
        first, second = [r for k, r in self.events if k == "FIRST"]
        self.assertNotIn("local_port", first)
        self.assertEqual(second["local_port"], 45100)

    def test_each_short_flow_survives_peer_deduplication(self):
        for token in (1, 2):
            self.f.accept(row(token))
            self.f.accept(row(token, state="Established", tx=12))
            self.f.accept(dict(kind="end", at=11, id=token))
        self.assertEqual(self.kinds().count("PEER"), 1)
        for k in ("FIRST", "ATTEMPT", "CONNECTED", "END"):
            self.assertEqual(self.kinds().count(k), 2)
        self.assertEqual(self.m.traffic["Amp"], 4)
        self.assertFalse(self.m.sockets)
        self.assertFalse(self.m.recent)

    def test_startup_placeholders_do_not_count_as_traffic(self):
        self.f.accept(row(tx=0, state="Established", initial=True))
        self.f.accept(row(tx=900, state="Established", initial=True))
        self.f.accept(dict(kind="pulse", at=11, dropped=0))
        self.f.accept(row(tx=903, state="Established", at=12))
        self.assertEqual(self.m.traffic["Amp"], 3)
        self.assertEqual(self.m.initial["Amp"], 900)
        self.assertNotIn("ATTEMPT", self.kinds())
        self.assertEqual(self.kinds().count("FIRST"), 1)

    def test_udp_unchanged_address_cannot_identify_a_datagram(self):
        self.f.accept(row(proto="UDP", tx=5))
        self.f.accept(row(proto="UDP", tx=23))
        first, = [d for k, d in self.events if k == "FIRST"]
        transfer, = [d for k, d in self.events if k == "TRANSFER"]
        self.assertTrue(first["peer_may_be_cached"])
        self.assertEqual(transfer["flow"], first["flow"])
        self.assertEqual(transfer["sent_delta"], 18)
        self.assertEqual(transfer["counter_scope"], "socket")
        self.assertFalse(transfer["destination_known"])
        self.assertNotIn("ip", transfer)
        self.assertNotIn("port", transfer)
        self.f.accept(row(proto="UDP", port=0, tx=30))
        unknown, = [d for k, d in self.events if k == "UNKNOWN"]
        self.assertTrue(unknown["counter_continuation"])

    def test_udp_counts_one_socket_across_peer_and_idle_changes(self):
        for port, tx in [(443, 5), (444, 12), (443, 23)]:
            self.f.accept(row(proto="UDP", port=port, tx=tx))
        self.assertEqual(self.m.initial["Amp"], 5)
        self.assertEqual(self.m.traffic["Amp"], 18)
        self.assertNotIn("ATTEMPT", self.kinds())
        growth = [r for k, r in self.events if k == "TRANSFER"]
        self.assertEqual([r["sent_delta"] for r in growth], [7, 11])
        self.assertTrue(all("ip" not in r and "flow" not in r for r in growth))
        self.assertEqual(growth[1]["prior_flow"], growth[0]["next_flow"])
        self.f.accept(dict(kind="pulse", at=71, dropped=0))
        self.f.accept(row(proto="UDP", at=72, tx=26))
        self.assertEqual(self.m.initial["Amp"], 5)
        self.assertEqual(self.m.traffic["Amp"], 21)
        self.f.accept(dict(kind="end", at=73, id=1))
        self.assertFalse(self.f.udp_previous)

    def test_udp_does_not_bridge_filtered_or_missing_destinations(self):
        self.f.accept(row(proto="UDP", tx=2))
        for hidden in (dict(ip="127.0.0.1"), dict(port=0)):
            self.f.accept(dict(row(proto="UDP", tx=100), **hidden))
            self.f.accept(row(proto="UDP", tx=200))
            k, event = self.events[-1]
            self.assertEqual(k, "TRANSFER")
            self.assertTrue(event["discontinuity"])
            self.assertIsNone(event["sent_delta"])
            self.assertNotIn("ip", event)
        self.assertEqual(self.m.initial["Amp"], 2)
        self.assertEqual(self.m.traffic["Amp"], 0)
        self.f.reset("test")
        self.assertFalse(self.f.udp_previous)

    def test_unresolved_udp_loss_and_idle_expiration(self):
        self.f.accept(row(port=0, proto="UDP", state=""))
        self.assertIn("UNKNOWN", self.kinds())
        self.assertFalse(self.m.seen)
        self.f.accept(dict(kind="pulse", at=71, dropped=2))
        self.assertFalse(self.f.active)
        self.assertEqual(self.m.losses["native pipe drops"], 2)

    def test_unknown_udp_growth_stays_separate_from_public_peers(self):
        e = dict(row(proto="UDP", port=0, tx=5), ip="::")
        for tx in (5, 5, 11, 1):
            self.f.accept(dict(e, tx=tx))
        self.f.accept(dict(kind="end", at=15, id=1))
        self.assertEqual(self.f.counts["unknown"], 1)
        self.assertEqual(self.f.counts["closed"], 1)
        self.assertFalse(self.m.traffic)
        self.assertFalse(self.m.seen)
        rows = [d for k, d in self.events if k == "TRANSFER"]
        self.assertEqual([r["sent_delta"] for r in rows], [6, None])
        self.assertTrue(rows[1]["discontinuity"])
        self.assertEqual(rows[0]["protocol"], "udp6")
        self.assertNotIn("ip", rows[0])
        self.assertFalse(rows[0]["destination_known"])

    def test_addressless_udp_summary_tracks_idle_family_change_and_filtered_boundary(self):
        e = dict(row(proto="UDP", port=0, tx=5), ip="::", rx=0)
        self.f.accept(e)
        self.f.accept(dict(kind="pulse", at=71, dropped=0))
        self.f.accept(dict(e, at=72, tx=11))
        self.f.accept(dict(e, at=73, tx=14, ip=""))
        self.f.accept(dict(e, at=74, tx=1, ip=""))
        self.f.accept(dict(e, at=75, tx=91, ip="127.0.0.1", port=44))
        self.f.accept(dict(e, at=76, tx=100))
        self.f.accept(dict(e, at=77, tx=108))
        self.m.summary()
        self.assertNotIn("TOTAL", self.kinds())
        rows = [d for k, d in self.events if k == "STATUS" and d.get("socket_peer_missing")]
        summary, = rows
        self.assertEqual(summary["initial_sent"], 5)
        self.assertEqual(summary["sent_growth"], 6 + 3 + 8)
        self.assertEqual(summary["received_growth"], 0)
        self.assertEqual(summary["incomplete_counter_observations"], 1)
        self.assertEqual(summary["continued_readings"], 3)
        self.assertEqual([d["protocol"] for k, d in self.events if k == "UNKNOWN"],
                         ["udp6", "udp6", "udp", "udp6"])
        self.assertTrue(all("ip" not in d and "port" not in d for _, d in self.events))
        self.assertFalse(self.m.seen)

    def test_missing_udp_summary_cannot_bridge_a_coverage_gap(self):
        e = dict(row(proto="UDP", port=0, tx=5), ip="::", rx=None)
        self.f.accept(e)
        self.f.reset("test")
        self.f.accept(dict(e, tx=15))
        self.m.summary()
        totals, = [d for k, d in self.events if k == "STATUS" and d.get("socket_peer_missing")]
        self.assertEqual(totals["initial_sent"], 20)
        self.assertIsNone(totals["sent_growth"])
        self.assertIsNone(totals["initial_received"])
        self.assertEqual(totals["incomplete_counter_observations"], 2)

    def test_exited_process_is_visible_but_cannot_enter_baseline(self):
        self.f.accept(dict(kind="unverified", id=88, at=40, seq=1, hint="Amp", proto="TCP"))
        self.assertIn("UNVERIFIED", self.kinds())
        self.assertEqual(self.events[-1][1]["subject"]["confidence"], "name-only")
        self.assertNotIn("ip", self.events[-1][1])
        self.assertFalse(self.m.seen)
        self.assertFalse(self.m.traffic)

    def test_unverified_reasons_are_fixed_and_never_expose_a_peer(self):
        captured = []
        monitor = hw.Monitor(lambda k, a, d, **fields: captured.append((k, d, fields)))
        flows = Flows(monitor)
        for i, reason in enumerate(("no-snapshot", "uncorroborated", "PRIVATE", ["PRIVATE"])):
            flows.accept(dict(kind="unverified", id=i, seq=i, at=40, hint="PRIVATE", proto="PRIVATE",
                              gap=reason, ip="192.0.2.33", port=12345, owner=dict(image="PRIVATE")))
        rows = [f for k, _, f in captured if k == "UNVERIFIED"]
        self.assertEqual([r["owner_gap"] for r in rows], ["no-snapshot", "uncorroborated", "lookup", "lookup"])
        self.assertNotRegex(str(captured), "PRIVATE|192.0.2.33|12345")
        self.assertFalse(monitor.seen)
        self.assertFalse(monitor.sockets)

    def test_ownership_change_closes_counter_and_retires_parent(self):
        self.f.accept(row(tx=3))
        prior = next(d["subject"] for k, d in self.events if k == "FIRST")
        child = dict(row()["owner"], process=42, parent=21)
        self.assertEqual(self.f.subject(child)["parent"], prior["process"])
        self.f.accept(dict(kind="owner_changed", id=1, at=12, process=21, image="known-image"))
        self.assertEqual(self.kinds()[-2:], ["END", "GAP"])
        self.assertFalse(self.f.active)
        self.assertFalse(self.m.sockets)
        self.assertIsNone(self.f.subject(child)["parent"])
        self.assertNotIn("image", self.events[-1][1])
        self.assertNotIn("process", self.events[-1][1])
        self.assertEqual(self.m.losses["owner discontinuity"], 1)
        self.f.accept(row(token=2, tx=13))
        self.assertEqual(self.m.traffic["Amp"], 0)
        self.assertNotEqual(self.f.subject(row()["owner"])["process"], prior["process"])

    def test_late_invalidation_cannot_erase_new_owner(self):
        owner = dict(row()["owner"], image="replacement")
        prior = self.f.subject(owner)
        self.f.accept(dict(kind="owner_changed", id=90, at=12, process=21, image="old"))
        self.assertEqual(self.f.subject(owner), prior)
        self.assertIsNone(self.events[-1][1]["flow"])

    def test_image_watch_failure_warns_only_when_counter_grows(self):
        for n in (0, 1, 1, 3):
            self.f.accept(dict(kind="pulse", dropped=0, at=10, watchFailures=n))
        self.assertEqual(self.kinds(), ["GAP", "GAP"])
        self.assertEqual(self.f.watch_failures, 3)

    def test_exit_snapshot_gets_its_own_lifetime_and_explicit_method(self):
        self.f.accept(row())
        later = dict(row()["owner"], process=57, parent=59, exit_snapshot=True, version="unknown")
        self.f.accept(dict(row(token=2), owner=later))
        first, second = [r["subject"] for k, r in self.events if k == "FIRST"]
        self.assertNotEqual(first["process"], second["process"])
        self.assertEqual(second["method"], "exit snapshot and recent CLI image")
        self.assertEqual(second["confidence"], "inferred")
        self.assertEqual(second["version"], "unknown")
        self.assertEqual(self.f.counts["exit_snapshot"], 1)

    def test_empty_image_uuid_is_not_an_executable_identity(self):
        event = row()
        event["owner"]["image"] = "00000000-0000-0000-0000-000000000000"
        self.f.accept(event)
        subject = next(r["subject"] for k, r in self.events if k == "FIRST")
        self.assertIsNone(subject["image"])
        self.assertEqual(subject["lifetime"], "kernel unique ID only")
        self.assertEqual(subject["confidence"], "inferred")
        self.assertEqual(self.f.counts["missing_image"], 1)

    def test_exec_replaces_the_owner_token(self):
        first = row()["owner"]
        one = self.f.subject(first)
        two = self.f.subject(dict(first, image="another-image"))
        self.assertNotEqual(one["process"], two["process"])

    def test_parent_inventory_order_reparent_exec_and_expiry(self):
        child = row(initial=True)
        parent = dict(row(token=2, initial=True),
                      owner=dict(child["owner"], app="Claude", process=19, parent=10))
        with patch("flows.time.monotonic", return_value=10):
            self.f.accept(child)
            self.f.accept(parent)
            self.f.accept(dict(kind="pulse", at=11, dropped=0))
            subject = next(d["subject"] for k, d in self.events if k == "FIRST")
            self.assertEqual(subject["parents"], ["Claude"])
            moved = dict(child["owner"], parent=1)
            self.assertEqual(self.f.subject(moved)["parent"], subject["parent"])
            self.f.subject(dict(parent["owner"], image="new"))
            self.assertIsNone(self.f.subject(moved)["parent"])
        with patch("flows.time.monotonic", return_value=71):
            self.f.accept(dict(kind="pulse", at=71, dropped=0))
        self.assertFalse(self.f.processes)
        self.assertFalse(self.f.tokens)

    def test_late_parent_window_and_retired_process_evidence(self):
        child = dict(row()["owner"], retired=True)
        with patch("flows.time.monotonic", return_value=1):
            s = self.f.subject(child)
            self.assertIn("socket image", s["method"])
            self.assertNotIn("birth", s)
        with patch("flows.time.monotonic", return_value=17):
            self.f.subject(dict(child, process=19, parent=3))
            self.assertIsNone(self.f.subject(child)["parent"])

    def test_totals_distinguish_missing_first_single_read_and_measured_zero(self):
        self.f.accept(dict(row(tx=0), rx=None))
        self.m.summary()
        first = next(fields for kind, fields in self.events if kind == "TOTAL")
        self.assertEqual(first["initial_sent"], 0)
        self.assertIsNone(first["sent_growth"])
        self.assertIsNone(first["initial_received"])
        self.assertIsNone(first["received_growth"])
        self.f.accept(row(tx=0))
        self.f.accept(dict(row(tx=0), rx=22))
        self.m.summary()
        last = [fields for kind, fields in self.events if kind == "TOTAL"][-1]
        self.assertEqual(last["sent_growth"], 0)
        self.assertEqual(last["received_growth"], 3)
        self.assertEqual(last["initial_received"], 19)
        self.assertEqual(last["incomplete_counter_observations"], 2)

    def test_totals_never_add_hidden_udp_growth_or_merge_resets(self):
        self.f.accept(dict(row(proto="UDP", tx=10), rx=30))
        self.f.accept(dict(row(proto="UDP", tx=100, port=0), rx=200))
        self.f.accept(dict(row(proto="UDP", tx=105), rx=220))
        self.f.accept(dict(row(proto="UDP", tx=110), rx=223))
        self.f.accept(dict(row(proto="UDP", tx=1), rx=2))
        self.m.summary()
        result = next(fields for kind, fields in self.events if kind == "TOTAL")
        self.assertEqual((result["initial_sent"], result["initial_received"]), (11, 32))
        self.assertEqual((result["sent_growth"], result["received_growth"]), (5, 3))
        self.assertEqual(result["incomplete_counter_observations"], 2)

    def test_local_filter_and_counter_reset(self):
        e = row()
        e["ip"] = "::ffff:127.0.0.1"
        self.f.accept(e)
        self.assertFalse(self.m.seen)
        self.f.include_local = True
        self.f.accept(e)
        self.f.accept(dict(e, tx=1))
        self.assertEqual(self.m.traffic["Amp"], 0)
        self.assertEqual(self.m.initial["Amp"], 11)

    def test_resume_before_pulse_expires_owners_and_udp_counters(self):
        def event(at, uptime, tx):
            return dict(row(at=at, tx=tx, proto="UDP"), uptimeMs=uptime,
                        callbackNs=at * 10**9, spanMs=0.01)
        self.f.accept(event(10, 9000, 1))
        self.f.accept(event(12, 11000, 5))
        self.f.accept(event(19, 12000, 20))
        self.f.accept(event(20, 13000, 23))
        self.assertEqual(self.m.traffic["Amp"], 7)
        first = [d for k, d in self.events if k == "FIRST"]
        self.assertEqual([d["interval"] for d in first], [1, 2])
        self.assertNotEqual(first[0]["subject"]["process"], first[1]["subject"]["process"])
        gap, = [d for k, d in self.events if k == "GAP"]
        self.assertEqual((gap["interrupted"], gap["sleep_change_ms"]), (1, 6000))
        self.assertIsNone(gap["missing_flows"])

    def test_clock_jump_clears_inventory_and_uncertain_samples_are_isolated(self):
        def event(at, sec, span=0, initial=False):
            return dict(row(at=at, initial=initial), uptimeMs=sec * 1000,
                        callbackNs=sec * 10**9, spanMs=span)
        self.f.accept(event(31, 3, initial=True))
        self.f.accept(event(20, 4))
        self.assertFalse(self.f.inventory)
        self.assertEqual(self.events[0][1]["wall_shift_ms"], -12000)
        self.f.accept(event(21, 5, span=400))
        self.f.accept(event(22, 6))
        self.f.accept(event(23, 7))
        self.assertEqual(self.f.interval, 4)
        self.assertEqual(self.kinds().count("FIRST"), 3)

    def test_loss_starts_new_interval_and_never_bridges_counters(self):
        self.f.accept(row(tx=10))
        self.f.accept(dict(kind="gap", reason="sequence", count=3))
        self.f.accept(row(tx=33))
        self.assertEqual(self.f.interval, 2)
        self.assertEqual(self.m.losses["sequence"], 3)
        self.assertEqual(self.m.initial["Amp"], 43)
        self.assertEqual(self.m.traffic["Amp"], 0)
        self.assertEqual(self.kinds().count("FIRST"), 2)

    def test_unknown_peer_cannot_inherit_the_prior_destination(self):
        self.f.accept(row(port=443, proto="UDP", state=""))
        self.f.accept(row(port=0, proto="UDP", state=""))
        self.assertIn("UNKNOWN", self.kinds())
        self.assertEqual(self.kinds().count("END"), 1)
        self.assertNotIn("ip", self.events[-1][1])

    def test_helper_key_changes_with_compiler_flags(self):
        import eventsource
        with patch("eventsource.os.uname", create=True) as system:
            system.return_value.machine = "x86_64"
            key = eventsource.artifact()
            with patch.object(eventsource, "BUILD_FLAGS", ("-O0",)):
                self.assertNotEqual(key, eventsource.artifact())
            self.assertEqual(key, eventsource.artifact())

    def test_cached_helper_permissions_and_symlinks(self):
        from eventsource import usable
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            binary = directory / "helper"
            binary.touch(mode=0o500)
            self.assertTrue(usable(binary))
            shortcut = directory / "link"
            shortcut.symlink_to(binary)
            self.assertFalse(usable(shortcut))
            binary.chmod(0o755)
            self.assertFalse(usable(binary))
            binary.chmod(0o500)
            directory.chmod(0o755)
            self.assertFalse(usable(binary))

    def test_late_source_warning_excludes_existing_inventory(self):
        self.f.accept(dict(row(initial=True), ageMs=9000))
        self.f.accept(dict(kind="pulse", at=11, dropped=0))
        self.assertEqual(self.f.late_flows, 0)
        self.f.accept(dict(row(token=2), ageMs=750))
        self.assertEqual(self.f.late_flows, 1)
        self.assertIn("GAP", self.kinds())
        self.f.accept(dict(kind="pulse", at=12, dropped=0, undescribed=1))
        self.assertEqual(self.kinds().count("GAP"), 2)

    def test_kernel_failures_are_not_app_counts_or_pipe_gaps(self):
        pulse = dict(kind="pulse", at=11, dropped=0)
        self.f.accept(row(tx=10))
        self.f.accept(dict(pulse, hostFailures={"add": 3, "update": 2}))
        self.f.accept(dict(pulse, hostFailures={}))
        self.f.accept(row(tx=11))
        self.assertEqual(self.f.host_failures, {"add": 3, "update": 2})
        self.assertEqual(self.kinds().count("GAP"), 1)
        self.assertFalse(self.m.losses)
        self.assertEqual(self.f.interval, 1)
        self.assertEqual(self.m.traffic["Amp"], 1)

    def test_unavailable_host_counters_warn_once_until_recovery(self):
        pulse = dict(kind="pulse", at=11, dropped=0, hostFailures=None)
        self.f.accept(pulse)
        self.f.accept(pulse)
        self.f.accept(dict(pulse, hostFailures={}))
        self.assertEqual(self.kinds(), ["GAP", "RECOVER"])

    def test_timeout_drains_queued_events_but_requires_a_current_heartbeat(self):
        from types import SimpleNamespace
        from eventsource import stream
        import os
        for fresh in (False, True):
            read, write = os.pipe()
            with os.fdopen(read, "rb") as pipe, os.fdopen(write, "wb", buffering=0) as sender:
                sender.write(b'{"seq":1,"kind":"pulse","sources":1,"at":1}\n')
                with patch("eventsource.time.monotonic", return_value=0) as now, \
                        patch("eventsource.time.clock_gettime_ns", return_value=32 * 10**9):
                    events = stream(SimpleNamespace(stdout=pipe))
                    self.assertEqual(next(events)["kind"], "pulse")
                    now.return_value = 31
                    sender.write(b'{"seq":2,"kind":"end","id":9}\n'
                                 b'{"seq":3,"kind":"pulse","sources":1,"at":2,"callbackNs":2000000000,"dropped":0}\n'
                                 b'{"seq":4,"kind":"end","id":10}\n')
                    if fresh:
                        sender.write(b'{"seq":5,"kind":"pulse","sources":1,"at":32,"callbackNs":32000000000}\n')
                    self.assertEqual(next(events)["kind"], "gap")
                    self.assertEqual(next(events)["id"], 9)
                    self.assertEqual(next(events)["kind"], "stale_pulse")
                    self.assertEqual(next(events)["id"], 10)
                    if fresh:
                        self.assertEqual(next(events)["kind"], "resumed")
                        self.assertEqual(next(events)["seq"], 5)
                    else:
                        with self.assertRaisesRegex(engine.Unavailable, "heartbeat did not recover"):
                            next(events)

    def test_first_read_backlog_cannot_signal_readiness_or_hide_delivery_failures(self):
        from types import SimpleNamespace
        from eventsource import stream
        import os
        read, write = os.pipe()
        with os.fdopen(read, "rb") as pipe, os.fdopen(write, "wb", buffering=0) as sender:
            sender.write(b'{"seq":1,"kind":"pulse","sources":1,"at":1,"callbackNs":1000000000,'
                         b'"dropped":0,"hostFailures":{"add":4}}\n'
                         b'{"seq":2,"kind":"end","id":9,"at":2}\n'
                         b'{"seq":3,"kind":"pulse","sources":1,"at":2,"callbackNs":2000000000,"dropped":0}\n'
                         b'{"seq":4,"kind":"pulse","sources":1,"at":8,"callbackNs":8000000000,"dropped":0}\n')
            with patch("eventsource.time.monotonic", return_value=10), \
                    patch("eventsource.time.clock_gettime_ns", return_value=8 * 10**9):
                events = stream(SimpleNamespace(stdout=pipe))
                rows = [next(events) for _ in range(6)]
            self.assertEqual([r["kind"] for r in rows],
                             ["gap", "stale_pulse", "end", "stale_pulse", "resumed", "pulse"])
            for r in (rows[0], rows[4]):
                self.assertIsNone(r["last_heartbeat"])
                self.assertEqual(r["heartbeat_age_ms"], 7000)
            for r in rows:
                self.f.accept(r)
            self.assertEqual(self.f.host_failures, {"add": 4})

    def test_reader_delayed_inside_read_warns_even_when_next_pulse_is_fresh(self):
        from types import SimpleNamespace
        from eventsource import stream
        import os
        read, write = os.pipe()
        with os.fdopen(read, "rb") as pipe, os.fdopen(write, "wb", buffering=0) as sender:
            sender.write(b'{"seq":1,"kind":"pulse","sources":1,"at":10}\n')
            with patch("eventsource.time.monotonic", side_effect=[0, 0, 0, 1, 8]):
                events = stream(SimpleNamespace(stdout=pipe))
                self.assertEqual(next(events)["kind"], "pulse")
                sender.write(b'{"seq":2,"kind":"pulse","sources":1,"at":18}\n')
                rows = [next(events) for _ in range(3)]
                self.assertEqual([r["kind"] for r in rows], ["gap", "resumed", "pulse"])
                self.assertEqual(rows[0]["last_heartbeat"], 10)
                self.assertEqual(rows[0]["heartbeat_age_ms"], 8000)

    def test_late_heartbeat_keeps_draining_and_recovers(self):
        from types import SimpleNamespace
        from eventsource import stream
        import os
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as pipe:
            with os.fdopen(writer, "wb") as sender:
                sender.write(b'{"seq":1,"kind":"pulse","sources":1,"at":1}\n')
                sender.write(b'{"seq":2,"kind":"pulse","sources":1,"at":7}\n')
            with patch("eventsource.time.monotonic", side_effect=[0, 0, 0, 7, 7]), \
                    patch("eventsource.os.read", side_effect=[
                        b'{"seq":1,"kind":"pulse","sources":1,"at":1}\n',
                        b'{"seq":2,"kind":"pulse","sources":1,"at":7}\n']):
                events = stream(SimpleNamespace(stdout=pipe))
                rows = [next(events) for _ in range(4)]
                self.assertEqual([r["kind"] for r in rows], ["pulse", "gap", "resumed", "pulse"])
                for r in rows[1:3]:
                    self.f.accept(r)
                self.assertEqual(self.kinds(), ["GAP", "RECOVER"])
                for _, fields in self.events:
                    self.assertEqual(fields["last_heartbeat"], 1)
                    self.assertEqual(fields["heartbeat_age_ms"], 7000)
                    self.assertIsNone(fields["missing_flows"])
                self.assertEqual(self.events[-1][1]["recovered_at"], 7)

    def test_buffer_backpressure_preserves_order_and_errors(self):
        from eventsource import buffered
        import threading
        import time
        reached = threading.Event()

        def source():
            yield {"kind": "first"}
            reached.set()
            yield {"kind": "second"}
            raise engine.Unavailable("source lost")

        with buffered(source(), capacity=1) as events:
            self.assertTrue(reached.wait(2))
            time.sleep(0.55)
            self.assertEqual(next(events)["kind"], "lag")
            self.assertEqual(next(events)["kind"], "first")
            self.assertEqual(next(events)["kind"], "second")
            with self.assertRaisesRegex(engine.Unavailable, "source lost"):
                next(events)

    def test_display_probe_keeps_only_fixed_notice_categories(self):
        from verify_display import notice_category
        self.assertEqual(notice_category(b" GAP ... Peer first seen over 500 ms PRIVATE"),
                         "late first sighting")
        self.assertEqual(notice_category(b" GAP ... PRIVATE"), "other coverage notice")
        self.assertEqual(notice_category(b" GAP Claude storage scan incomplete (PRIVATE)"),
                         "Claude storage incomplete")
        self.assertEqual(notice_category(b" GAP logs scan incomplete at stop"),
                         "evidence incomplete at stop")
        self.assertEqual(notice_category(b" GAP ... scan incomplete PRIVATE"),
                         "other coverage notice")
        self.assertEqual(notice_category(b" GAP Amp log skipped 1 malformed or oversized candidates"),
                         "log candidates skipped")
        self.assertEqual(notice_category(b" GAP ... macOS socket event delivery failed"),
                         "kernel delivery")

    def test_failed_watch_returns_partial_counts_without_raw_lines(self):
        from types import SimpleNamespace
        from verify_display import measure
        lines = [b" LIVE events |\n", b" GAP Monitor event heartbeat did not recover PRIVATE\n"]
        watch = SimpleNamespace(stdout=lines, poll=lambda: 1, wait=lambda timeout: 1)
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(measure(None, watch, 50, False, False), 1)
        result = out.getvalue()
        self.assertIn("Incomplete watch | exit 1", result)
        self.assertIn("received 0 displayed 0", result)
        self.assertIn("heartbeat timeout", result)
        self.assertNotIn("PRIVATE", result)

    def test_buffer_shutdown_releases_blocked_producer(self):
        from eventsource import buffered
        import itertools
        import threading
        with buffered(itertools.repeat({"kind": "pulse"}), capacity=1) as events:
            self.assertEqual(next(events)["kind"], "pulse")
        self.assertFalse(any(t.name == "event-pipe" for t in threading.enumerate()))

    def test_stream_supervision(self):
        from types import SimpleNamespace
        from eventsource import stream
        import os
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as pipe:
            with os.fdopen(writer, "wb") as sender:
                sender.write(b'{"seq":1,"kind":"pulse","sources":1}\n')
                sender.write(b'{"seq":4,"kind":"end","id":55}\n')
            events = stream(SimpleNamespace(stdout=pipe))
            self.assertEqual(next(events)["kind"], "pulse")
            self.assertEqual(next(events), dict(kind="gap", reason="sequence", count=2))
            self.assertEqual(next(events)["kind"], "end")
            with self.assertRaisesRegex(engine.Unavailable, "exited"):
                next(events)

    def test_callback_and_pipe_clocks_are_ordered_and_optional_for_legacy_rows(self):
        from types import SimpleNamespace
        import os
        from eventsource import stream
        read, write = os.pipe()
        with os.fdopen(read, "rb") as pipe, os.fdopen(write, "wb", buffering=0) as writer:
            writer.write(b'{"seq":1,"kind":"flow","callbackNs":9}\n'
                         b'{"seq":2,"kind":"end"}\n'
                         b'{"seq":3,"kind":"flow","callbackNs":11}\n')
            with patch("eventsource.time.clock_gettime_ns", return_value=10):
                events = stream(SimpleNamespace(stdout=pipe))
                first = next(events)
                self.assertEqual(first["pipeNs"], 10)
                self.assertNotIn("pipeNs", next(events))
                with self.assertRaisesRegex(engine.Unavailable, "invalid native"):
                    next(events)
        self.f.accept(dict(row(), callbackNs=first["callbackNs"], pipeNs=first["pipeNs"]))
        fields = next(r for k, r in self.events if k == "FIRST")
        self.assertEqual((fields["native_callback_ns"], fields["pipe_read_ns"]), (9, 10))

    def test_stop_ignores_queued_refresh_and_keeps_later_counters(self):
        from types import SimpleNamespace
        from eventsource import stream
        import os
        read, write = os.pipe()
        with os.fdopen(read, "rb") as pipe, os.fdopen(write, "wb", buffering=0) as writer:
            writer.write(b'{"seq":1,"kind":"pulse","sources":1,"refreshBeganNs":0}\n')
            events = stream(SimpleNamespace(stdout=pipe), stopping=lambda: True)
            self.assertEqual(next(events)["seq"], 1)
            writer.write(b'{"seq":2,"kind":"pulse","sources":1,"refreshBeganNs":1}\n'
                         b'{"seq":3,"kind":"flow","tx":9}\n'
                         b'{"seq":4,"kind":"pulse","sources":1,"refreshBeganNs":3}\n'
                         b'{"seq":5,"kind":"flow","tx":12}\n')
            with patch("eventsource.time.clock_gettime_ns", return_value=2):
                self.assertEqual([e["seq"] for e in events], [2, 3, 4])

    def test_no_final_refresh_cannot_finish_cleanly(self):
        from types import SimpleNamespace
        from eventsource import stream
        with patch("eventsource.select.select", side_effect=[([1], [], []), ([], [], [])]), \
                patch("eventsource.os.read", return_value=b'{"seq":1,"kind":"pulse","sources":1}\n'), \
                patch("eventsource.time.monotonic", side_effect=[0, 0, 0, 1, 6]):
            events = stream(SimpleNamespace(stdout=SimpleNamespace(fileno=lambda: 1)),
                            seconds=1, stopping=lambda: False)
            self.assertEqual(next(events)["seq"], 1)
            with self.assertRaisesRegex(engine.Unavailable, "final counter refresh"):
                next(events)

    def test_second_interrupt_forces_stop_and_restores_handler(self):
        import signal
        original = signal.getsignal(signal.SIGINT)
        with self.assertRaises(KeyboardInterrupt), engine.interrupts(lambda: True) as stopping:
            interrupt = signal.getsignal(signal.SIGINT)
            interrupt(signal.SIGINT, None)
            self.assertTrue(stopping())
            interrupt(signal.SIGINT, None)
            self.fail("second interrupt ignored")
        self.assertIs(signal.getsignal(signal.SIGINT), original)

    def test_no_fallback_after_ready(self):
        from contextlib import nullcontext
        def broken(*args):
            yield dict(kind="pulse", at=1234, dropped=0)
            raise engine.Unavailable("interrupted")
        with patch("harnesswatch.sys", platform="darwin"), \
                patch("engine.helper", return_value=nullcontext()), patch("engine.stream", broken), \
                patch("sys.argv", ["hw", "--network-only"]), patch("harnesswatch.live") as sampled, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(hw.main(), 1)
            sampled.assert_not_called()

    def test_probe_only_verifies_observed_features(self):
        seen = engine.observed_features(row())
        caps = engine.capabilities("events", seen, ready=True)
        self.assertIn("tcp4", engine.observed_features(dict(row(), ip="::ffff:127.0.0.1")))
        for key in ("collector", "owner", "direction", "tcp4", "bytes"):
            self.assertEqual(caps[key]["status"], "verified")
        for key in ("udp6", "tcp6", "close"):
            self.assertEqual(caps[key]["status"], "untested")
        for key in ("deny", "hold", "terminate", "retry", "inspection", "hostname"):
            self.assertEqual(caps[key]["status"], "unavailable")
        self.assertNotIn("udp6", engine.observed_features(
            dict(row(port=0, proto="UDP", state=""), ip="::", attempts=0)))

    def test_include_local_cannot_fall_back_during_probe(self):
        with patch("engine.helper", side_effect=engine.Unavailable("offline")), \
                patch("engine.probe_sampled") as sample, redirect_stdout(io.StringIO()):
            self.assertEqual(engine.probe("auto", require_local=True), 1)
            sample.assert_not_called()

    def test_sampled_probe_rejects_empty_and_denied_sources(self):
        with patch("macos.processes", return_value={1: True}), \
                patch("macos.feed", return_value=["time,,bytes_in,bytes_out"]):
            with self.assertRaises(engine.Unavailable):
                engine.probe_sampled()
        output = io.StringIO()
        with patch("engine.probe_sampled", side_effect=PermissionError("PRIVATE")), \
                redirect_stdout(output):
            self.assertEqual(engine.probe("sampled"), 1)
        self.assertIn("permission denied", output.getvalue())
        self.assertNotIn("PRIVATE", output.getvalue())

    def test_replay_never_launches_an_event_probe(self):
        from contextlib import redirect_stderr
        with patch("engine.helper") as helper, redirect_stderr(io.StringIO()), \
                patch("sys.argv", ["hw", "--replay", "sample", "--capabilities"]):
            with self.assertRaises(SystemExit):
                hw.main()
            helper.assert_not_called()

    def test_native_required_does_not_silently_sample(self):
        with patch("harnesswatch.sys", platform="darwin"), \
                patch("engine.helper", side_effect=engine.Unavailable("test unavailable")), \
                patch("sys.argv", ["hw", "--network-only", "--backend", "events"]), \
                patch("harnesswatch.live") as sampled, redirect_stdout(io.StringIO()):
            self.assertEqual(hw.main(), 1)
            sampled.assert_not_called()

    def test_auto_discloses_sampled_fallback(self):
        out = io.StringIO()
        with patch("harnesswatch.sys", platform="darwin"), \
                patch("engine.helper", side_effect=engine.Unavailable("test unavailable")), \
                patch("sys.argv", ["hw", "--network-only"]), \
                patch("harnesswatch.live") as sampled, redirect_stdout(out):
            self.assertEqual(hw.main(), 0)
            sampled.assert_called_once()
            self.assertIn("Falling back", out.getvalue())
