import contextlib
import io
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import harnesswatch as hw
import macos


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.m = hw.Monitor(lambda *args, **kw: self.events.append(args))
        self.header = ",bytes_in,bytes_out,"
        self.good = "tcp4 10.0.0.1:12<->1.1.1.1:443,25,42,"

    def test_compact_display_preserves_changes_evidence_and_gaps(self):
        display = hw.Display(False)
        peer = dict(ip="1.1.1.1", port=443, protocol="tcp4", component="cli")
        first = dict(peer, subject=dict(component="cli", method="kernel-path", image="A"))

        def show(kind, fields=first, clock=1):
            return display.show("events", kind, "OpenCode", fields, clock)

        self.assertTrue(show("NEW", peer))
        self.assertFalse(show("FIRST"))
        self.assertFalse(show("CONNECTED"))
        self.assertTrue(show("FIRST", clock=30_000_000_001))
        self.assertTrue(show("FIRST", dict(first, changes=["new"])))
        self.assertTrue(show("FIRST", dict(first, protocol="udp4")))
        self.assertTrue(show("FIRST", dict(first, subject=dict(first["subject"], image="B"))))
        for kind in ("LOG", "UNKNOWN", "UNVERIFIED", "GAP"):
            self.assertTrue(show(kind, {}))
        self.assertTrue(show("FIRST"))
        self.assertTrue(hw.Display(True).show("events", "TRANSFER", "OpenCode", {}, 0))
        bundle = dict(peer, component="bundle")
        desktop = dict(bundle, subject=dict(component="bundle", method="kernel-path", function="Desktop"))
        self.assertTrue(show("NEW", bundle))
        self.assertTrue(show("FIRST", desktop))
        self.assertFalse(show("FIRST", desktop))
        self.assertTrue(show("FIRST", dict(bundle, subject=dict(desktop["subject"], function="Bundled helper"))))

    def test_interrupt_after_broken_stream(self):
        def broken():
            yield self.header
            yield "Claude.99"
            for _ in range(50):
                yield self.good.replace("25", "bad")
            self.assertIn("malformed", str(self.events))
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            hw.parse_nettop(broken(), self.m, lambda: {99: "Claude"})
        self.assertEqual(self.m.losses["malformed"], 50)
        self.assertEqual(self.m.result(), 1)

    @unittest.skipUnless(hasattr(time, "tzset"), "requires POSIX local time")
    def test_sample_time_during_repeated_hour_and_midnight(self):
        # Isolate the time zone from live collector threads and the rest of the suite.
        code = """
from datetime import datetime, timezone
from unittest.mock import patch
import harnesswatch as hw
for hour, minute, raw, age in [(5, 30, '01:29:58', 2), (6, 30, '01:29:58', 2),
                                (6, 0, '01:59:59', 1), (4, 0, '23:59:59', 1)]:
    now = datetime(2026, 11, 1, hour, minute, tzinfo=timezone.utc).timestamp()
    with patch('harnesswatch.time.time', return_value=now):
        assert hw.source_time(raw).timestamp() == now - age, (hour, minute, raw)
"""
        subprocess.run([sys.executable, "-B", "-c", code], check=True,
                       env=dict(os.environ, TZ="America/New_York"), cwd=Path(hw.__file__).parent)

    def test_possible_deleted_executable_warns_without_attributing_by_name(self):
        for name in ("SkyComputerUseS", "SkyComputerUseService", "2.1.358", "2.1.35x"):
            hw.parse_nettop([self.header, name + ".42,0,0,", self.good], self.m, lambda: {})
        self.assertEqual(self.m.losses["unresolved"], 3)
        self.assertEqual(self.m.observations, 0)
        self.assertIsNone(hw.classify("2.1.358", replay=True))

    def test_replay_and_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.csv"
            path.write_text("app,remote_ip,port\nCodex,1.1.1.1,443\n")
            self.m.baseline = hw.baseline(path)
            rows = ["language_server.8", "ClaudeNotes.9", "Codex.42"]
            path.write_text("".join(json.dumps(["2026-01-01T01:00:00Z", x,
                            "tcp4", 9, "1.1.1.1", 443, 1, 2]) + "\n" for x in rows))
            hw.replay([path], self.m)
            self.assertEqual(self.m.observations, 1)
            self.assertEqual(self.m.losses["unresolved"], 1)
            self.assertEqual(self.events[-1][:2], ("KNOWN", "Codex"))

    def test_replay_cannot_infer_identity_from_a_bundle_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "legacy"
            rows = ["codex-work/ChatGPT.app/Contents/MacOS/CodexNotes.4",
                    "other/.gemini/antigravity/language_server.5", "ChatGPT.6"]
            path.write_text("".join(json.dumps(["2026-01-01T00:00:00Z", name, "tcp4",
                            42, "1.1.1.1", 443, 1, 1]) + "\n" for name in rows))
            peers = []
            monitor = hw.Monitor(lambda *a, **k: peers.append(k) if a[0] == "PEER" else None)
            hw.replay([path], monitor)
            self.assertEqual(monitor.observations, 1)
            self.assertEqual(monitor.losses["unresolved"], 1)
            self.assertEqual(peers[0]["subject"]["role"], "shared")
            self.assertEqual(peers[0]["subject"]["confidence"], "name-only")

    def test_replay_rejects_malformed_and_oversized_rows_without_raw_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "legacy"
            prefix = ["2026-01-01T00:00:00Z", "amp.4", "tcp4", 42, "1.1.1.1", 443]
            for bad in [True, -1, 2**64, 1.5, "CANARY" * 12000]:
                path.write_text(json.dumps(prefix + [bad, 1]))
                with self.assertRaisesRegex(ValueError, "^invalid recording row 1$"):
                    hw.replay([path], self.m)
            self.assertFalse(self.events)

    def test_delayed_owner_and_pid_reuse(self):
        index = macos.Lifetimes(hw.classify, self.m.send)
        old = macos.Owner("Claude", 1, "bundle component")
        new = macos.Owner("Amp", 7, "CLI candidate")
        index.frames.extend([(4, {99: old}), (6, {}), (8, {99: new})])
        self.assertEqual(index.lookup(99, 3), old)
        self.assertIsNone(index.lookup(99, 5))
        self.assertIsNone(index.lookup(99, 6.5))
        self.assertEqual(index.lookup(99, 7.5), new)
        with patch("macos.processes", return_value={}):
            self.assertIsNone(index.lookup(99, 9))

    def test_lagged_snapshot_requires_fresh_kernel_confirmation(self):
        index = macos.Lifetimes(hw.classify, self.m.send)
        owner = macos.Owner("Claude", 5, "CLI candidate")
        with patch("macos.processes", return_value={99: owner}) as fresh:
            self.assertIsNone(index.lookup(99, 4, True))
            self.assertEqual(index.lookup(99, 6, True), owner)
            fresh.assert_called_with(hw.classify, only=99)
            self.assertIsNone(index.lookup(99, 6, False))

    def test_reset_during_snapshot_drops_pre_resume_frames(self):
        index = macos.Lifetimes(hw.classify, self.m.send)
        old = macos.Owner("Claude", 1, "bundle component")
        index.frames.append((4, {99: old}))
        stop = threading.Event()

        def snapshot(classify):
            index.reset()
            stop.set()
            return {99: old}

        with patch("macos.processes", side_effect=snapshot):
            index.run(stop)
        self.assertFalse(index.frames)

    def test_snapshot_retry(self):
        index = macos.Lifetimes(hw.classify, self.m.send)
        stop = threading.Event()
        with patch("macos.processes", side_effect=[OSError(), {}]), patch.object(
                stop, "wait", side_effect=[False, True]) as wait:
            stop.is_set = lambda: wait.call_count >= 2
            index.run(stop)
        self.assertEqual([e[0] for e in self.events][:2], ["GAP", "RECOVER"])

    def test_sampled_owner_rechecks_user_and_start_time(self):
        import struct
        with patch("macos.ctypes.CDLL") as library, patch("macos.os.getuid", return_value=501):
            kernel = library.return_value

            def path(pid, buf, size):
                buf.value = b"/bin/amp"
                return len(buf.value)

            kernel.proc_pidpath.side_effect = path
            for actual, uid, real, start in [(99, 502, 501, 1), (99, 501, 502, 1),
                                             (100, 501, 501, 1), (99, 501, 501, 2)]:
                frames = iter([(99, 501, 501, 1), (actual, uid, real, start)])

                def info(pid, flavor, arg, buf, size):
                    if flavor == 17:
                        return 0
                    seen, effective, ruid, when = next(frames)
                    struct.pack_into("=5I", buf, 12, seen, 1, effective, 1, ruid)
                    buf[-2] = when
                    return size

                kernel.proc_pidinfo.side_effect = info
                self.assertFalse(macos.processes(hw.classify, only=99))

    def test_sampled_image_change_during_lookup_rejects_owner(self):
        import struct
        with patch("macos.ctypes.CDLL") as library, patch("macos.os.getuid", return_value=501):
            kernel = library.return_value
            images = iter([1, 2])
            def path(pid, buf, size):
                buf.value = b"/bin/amp"
                return len(buf.value)
            def info(pid, flavor, arg, buf, size):
                if flavor == 17:
                    buf[0], buf[2] = next(images), 11
                else:
                    struct.pack_into("=5I", buf, 12, 99, 1, 501, 1, 501)
                    buf[-2] = 1
                return size
            kernel.proc_pidpath.side_effect = path
            kernel.proc_pidinfo.side_effect = info
            self.assertFalse(macos.processes(hw.classify, only=99))
            images = iter([0, 0])
            self.assertEqual(macos.processes(hw.classify, only=99)[99].identity, (11, None))

    def test_sampled_image_break_withholds_both_directions_and_resumes(self):
        for family, identity in (("Amp", (55, "NEW")), ("Amp", None), ("Amp", (56, "OLD")),
                                 ("Claude", (55, "NEW")), ("Codex", None)):
            captured = []
            monitor = hw.Monitor(lambda k, a, d, **f: captured.append((k, a, d, f)))
            tracker = hw.engine.SampledFlows(monitor)
            old = macos.Owner("Amp", 3, "CLI candidate", identity=(55, "CANARY"))
            new = macos.Owner(family, 3, "CLI candidate", identity=identity)
            owners = iter([old, new, new])
            rows = []
            for rx, tx in ((25, 42), (100, 111), (106, 115)):
                rows.extend([self.header, "amp.99", self.good.replace("25,42", f"{rx},{tx}")])
            hw.parse_nettop(rows, monitor, lambda: {99: next(owners)}, tracker)
            first, second = [f for k, a, d, f in captured if k == "FIRST"]
            self.assertNotEqual(first["subject"]["process"], second["subject"]["process"])
            self.assertTrue(second["discontinuity"] and second["counter_continuation"])
            for k, a, d, f in captured:
                if k in ("FIRST", "PEER") and f["first_sent"] != 42:
                    self.assertIsNone(f["first_sent"])
                    self.assertIsNone(f["first_received"])
            self.assertNotIn("CANARY", str(captured))
            self.assertEqual(monitor.losses["owner discontinuity"], 1)
            self.assertEqual(sum(monitor.initial.values()), 42)
            self.assertEqual(sum(monitor.initial_received.values()), 25)
            self.assertEqual(monitor.traffic[family], 4)
            self.assertEqual(monitor.received[family], 6)
            self.assertEqual(len(tracker.active), 1)

    def test_kernel_path_over_label(self):
        # The kernel identifies Amp, despite a conflicting process display name.
        index = macos.Lifetimes(hw.classify, self.m.send)
        index.frames.append((float("inf"), {99: macos.Owner("Amp", 1, "CLI candidate")}))
        rows = ["time,,bytes_in,bytes_out,", "12:00:01,Claude.99,0,0,",
                "12:00:01," + self.good, "12:00:01,Claude.42,0,0,",
                "12:00:01," + self.good]
        hw.parse_nettop(rows, self.m, lambda: index)
        self.assertEqual(self.events[0][:2], ("PEER", "Amp"))
        self.assertEqual(self.m.losses["unresolved"], 1)

    def test_sampled_language_server_function_follows_owner_not_socket_name(self):
        captured = []
        monitor = hw.Monitor(lambda k, a, d, **f: captured.append((k, d, f)))
        tracker = hw.engine.SampledFlows(monitor)
        owners = iter([macos.Owner("Antigravity", 1, "bundle component", hint)
                       for hint in ("Language server", "CANARY")])
        rows = [self.header, "language_server.99", self.good] * 2
        hw.parse_nettop(rows, monitor, lambda: {99: next(owners)}, tracker)
        first, other = [(d, f) for k, d, f in captured if k == "FIRST"]
        self.assertIn("inferred Language server", first[0])
        self.assertEqual(first[1]["subject"]["function"], "Language server")
        self.assertNotIn("function", other[1]["subject"])
        self.assertNotIn("CANARY", str(captured))
        self.assertNotEqual(first[1]["subject"]["process"], other[1]["subject"]["process"])
        self.assertTrue(any(k == "END" and f["reason"] == "component changed" for k, _, f in captured))

    def test_sampled_local_scope_and_local_port(self):
        rows = [self.header, "amp.99", self.good,
                "tcp6 ::1.51243<->::1.8080,1,2,",
                "tcp4 127.0.0.1:3938<->127.0.0.1:8080,1,2,"]
        for local in (False, True):
            captured = []
            m = hw.Monitor(lambda k, a, d, **f: captured.append((k, f)), include_local=local)
            hw.parse_nettop(rows, m, lambda: {99: "Amp"}, hw.engine.SampledFlows(m))
            first = [f for k, f in captured if k == "FIRST"]
            if local:
                self.assertEqual([f["local_port"] for f in first], [12, 51243, 3938])
            else:
                self.assertEqual(len(first), 1)
                self.assertNotIn("local_port", first[0])
                self.assertNotIn("127.0.0.1", str(captured))

    def test_sampled_missing_bytes_keep_peer_and_only_compare_known_directions(self):
        captured = []
        m = hw.Monitor(lambda k, a, d, **f: captured.append((k, f)))
        tracker = hw.engine.SampledFlows(m)
        rows = []
        for rx, tx in (("", ""), (12, 100), ("", 107), (20, 109), (23, 110)):
            rows.extend([self.header, "amp.99", f"tcp6 ::1.321<->2606:4700:4700::1111.443,{rx},{tx},"])
        hw.parse_nettop(rows, m, lambda: {99: "Amp"}, tracker)
        self.assertEqual(m.observations, 5)
        self.assertEqual(m.missing_counters, 2)
        self.assertEqual(m.losses["malformed"], 0)
        first, = [f for k, f in captured if k == "FIRST"]
        self.assertEqual(first["time_basis"], "sampled process timestamp")
        self.assertIsNone(first["first_sent"])
        self.assertIsNone(first["first_received"])
        self.assertEqual(sum(k == "STATUS" for k, _ in captured), 1)
        changes = [f for k, f in captured if k == "TRANSFER"]
        self.assertEqual([(f["sent_delta"], f["received_delta"]) for f in changes],
                         [(None, None), (7, None), (2, None), (1, 3)])
        self.assertEqual([f["discontinuity"] for f in changes], [True, True, True, False])
        self.assertNotIn("Amp", m.initial)
        self.assertNotIn("Amp", m.initial_received)
        self.assertEqual((m.traffic["Amp"], m.received["Amp"]), (10, 3))
        self.assertNotIn("END", [k for k, _ in captured])

    def test_sampled_nonempty_damaged_counts_still_fail(self):
        for raw in ("x", " ", "-1", "1_0", str(2**64), "9"*4096):
            with self.assertRaises(ValueError):
                hw.sampled_counter(raw)
        self.assertEqual(hw.sampled_counter("0"), 0)
        self.assertIsNone(hw.sampled_counter(""))

    def test_sampled_disappearance_splits_counters_before_port_reuse(self):
        captured = []
        monitor = hw.Monitor(lambda k, a, d, **f: captured.append((k, f)))
        tracker = hw.engine.SampledFlows(monitor)
        rows = []
        for sent in (42, 50, None, 201, 2, 8):
            rows.extend([self.header, "Claude.99"])
            if sent is not None:
                rows.append(self.good.replace("42", str(sent)))
        hw.parse_nettop(rows, monitor, lambda: {99: macos.Owner("Claude", 3, "CLI candidate")}, tracker)
        self.assertEqual(monitor.traffic["Claude"], 14)
        self.assertEqual(monitor.initial["Claude"], 245)
        self.assertEqual(monitor.discontinuities["Claude"], 1)
        self.assertEqual([f["flow"] for k, f in captured if k == "FIRST"], [1, 2, 3])
        self.assertEqual([f["sent_delta"] for k, f in captured if k == "TRANSFER"], [8, 6])
        ends = [f for k, f in captured if k == "END"]
        self.assertEqual([e["reason"] for e in ends], ["absent from next sample", "counters decreased"])
        self.assertTrue(all(e["estimated"] for e in ends))
        self.assertEqual(len(tracker.active), 1)
        self.assertEqual(len(monitor.sockets), 1)

    def test_incomplete_sample_does_not_imply_a_confirmed_close(self):
        tracker = hw.engine.SampledFlows(self.m)
        rows = [self.header, "Claude.99", self.good, self.header, "Claude.99", self.good.replace("42", "xx")]
        hw.parse_nettop(rows, self.m, lambda: {99: "Claude"}, tracker)
        self.assertIn("missing from incomplete sample (estimated)", str(self.events))
        self.assertFalse(tracker.active)
        self.assertFalse(self.m.sockets)

    def test_sampled_pid_reuse_and_clock_reset_break_comparisons(self):
        tracker = hw.engine.SampledFlows(self.m)
        for start, tx in [(2, 1), (3, 200), (3, 900)]:
            if tx == 900:
                tracker.reset()
            tracker.begin()
            tracker.observe("time", "Claude", (99, start), "tcp4", "local", ("1.1.1.1", 443),
                            0, tx, "bundle component")
            tracker.complete()
        self.assertFalse(self.m.traffic)
        self.assertEqual(tracker.serial, 3)
        self.assertEqual(tracker.process_serial, 3)
        self.assertEqual(tracker.interval, 2)

    def test_stale_completion_waits_for_fresh_pass_before_recovering(self):
        events = []
        readers = hw.engine.Readers(None, lambda *a, **kw: events.append((a, kw)))
        readers.threads = [threading.Thread(name="pixels")]
        readers.started = 100

        def pixels():
            now[0] += 16
            readers.stop.set()

        now = [100]
        with patch("engine.time.monotonic", side_effect=lambda: now[0]):
            readers.run(pixels)
            self.assertEqual(readers.health(), {"pixels": 0})
            readers.check_freshness()
            readers.check_freshness()
            self.assertEqual(len(events), 1)
            readers.completed["pixels"] = 116, 117
            now[0] = 131
            readers.check_freshness()
            self.assertEqual(readers.health(), {"pixels": 14})
            now[0] += 0.001
            readers.check_freshness()
        self.assertEqual([a[0] for a, kw in events], ["GAP", "RECOVER", "GAP"])
        self.assertTrue(all(kw["gap_scope"] == "evidence" for a, kw in events))

    def test_slow_cache_does_not_block_logs_or_network(self):
        started, release, other = threading.Event(), threading.Event(), threading.Event()

        def cache():
            started.set()
            release.wait(3)

        def logs():
            other.set()

        class Readers:
            def readers(self):
                return cache, logs

        def stream(seconds, heartbeat):
            heartbeat()
            yield "time,,bytes_in,bytes_out,"
            self.assertTrue(started.wait(1))
            self.assertTrue(other.wait(1))
            with patch("diagnostics.FRESH_SECONDS", 0):
                heartbeat()
                heartbeat()
            self.assertEqual(sum("cache scan overdue" in row[2] for row in self.events), 1)
            yield "12:34:00,Claude.99,0,0,"
            yield "12:34:00," + self.good
            self.assertEqual(self.m.observations, 1)
            self.assertFalse(release.is_set())
            release.set()

        with patch("macos.feed", stream), patch("macos.processes", return_value={}), \
                patch.object(macos.Lifetimes, "lookup", return_value="Claude"):
            hw.live(self.m, Readers(), 1)
        self.assertIn("LIVE sampled", str(self.events))

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS libproc")
    def test_own_process_has_a_kernel_path_and_start_time(self):
        import os
        import time
        before = time.time()
        # Framework builds can execute Python.app behind the python3 symlink.
        owners = macos.processes(lambda exe: "Python" if Path(exe).name.lower().startswith("python")
                                 and Path(exe).is_absolute() else None)
        self.assertEqual(owners[os.getpid()].app, "Python")
        self.assertLessEqual(owners[os.getpid()].start, before)

    def test_failed_collector_preserves_totals(self):
        def failed(*args):
            yield "time,,bytes_in,bytes_out,"
            yield "12:34:00,Claude.99,0,0,"
            yield "12:34:00," + self.good
            raise ValueError("nettop stopped unexpectedly")
        output = io.StringIO()
        with patch("harnesswatch.sys", platform="darwin", stderr=output), \
                patch.object(sys, "argv", ["hw", "--network-only", "--backend", "sampled"]), \
                patch("macos.feed", failed), patch("macos.processes", return_value={}), \
                patch.object(macos.Lifetimes, "begin_sample"), \
                patch.object(macos.Lifetimes, "lookup", return_value="Claude"), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(hw.main(), 1)
        self.assertIn("TOTAL", output.getvalue())
        self.assertIn("nettop stopped unexpectedly", output.getvalue())
