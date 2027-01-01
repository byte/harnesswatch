"""Offline adapter fixtures. Never count these as native observation evidence."""
import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import harnesswatch as hw
import linuxwatch
import portable
import reports


@unittest.skipIf(os.name == "nt", "uses POSIX links")
class LinuxTables(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.task = self.root / "313"
        for name in ("self/net", "self/ns", "313/ns", "313/fd"):
            (self.root / name).mkdir(parents=True)
        for name in ("self", "313"):
            (self.root / name / "ns/net").symlink_to("net:[4]")
        image = self.root / "codex"
        image.touch()
        (self.task / "exe").symlink_to(image)
        (self.task / "fd/4").symlink_to("socket:[37]")
        self.uid = os.getuid()
        (self.task / "status").write_text("Uid:\t" + "\t".join([str(self.uid)] * 4) + "\n")
        (self.task / "stat").write_text("313 (A ) B\n) S " + "0 " * 18 + "456 0")
        self.table = self.root / "self/net/tcp"
        self.table.write_text("sl local_address rem_address inode\n"
                              f"0: 0100007F:0123 01010101:01BB 01 000:000 00:00 00 {self.uid} 0 37\n")
        (self.root / "self/net/udp").write_text("sl local_address rem_address inode\nbad\n")

    def test_procfs_join(self):
        sample = linuxwatch.snapshot(self.root)
        row, = sample.rows
        self.assertEqual(row[:1], ("Codex",))
        self.assertEqual(row[1][:2], (313, 456))
        self.assertEqual(row[4], ("1.1.1.1", 443))
        self.assertEqual(sample.malformed, 1)
        self.assertEqual(sample.protocols["tcp6"], "unavailable")
        self.assertEqual(sample.coverage("linux")["bytes"]["status"], "unavailable")
        self.assertEqual(linuxwatch.endpoint(b"00000000000000000000000001000000:0035", True),
                         ("::1", 53))

    def test_deleted_executable_keeps_identity_without_broadening_firewall_matches(self):
        real = os.readlink
        for image, expected in (("/bin/codex", "Codex"),
                                ("/tmp/.local/share/claude/versions/2.1.358", "Claude"),
                                ("/bin/codex-other", None), ("/bin/codex (deleted)", None)):
            reported = image + " (deleted)"
            def link(path):
                return reported if path == self.task / "exe" else real(path)
            with self.subTest(image=image), patch("linuxwatch.os.readlink", side_effect=link):
                self.assertIsNone(linuxwatch.candidate(reported))
                sample = linuxwatch.snapshot(self.root)
                self.assertEqual([r[0] for r in sample.rows], [expected] if expected else [])

    def test_namespace_uid_and_descriptor_changes(self):
        real = os.readlink
        for suffix, value in (("ns/net", "net:[5]"), ("fd/4", "socket:[38]")):
            def changed(path):
                return value if path == self.task / suffix else real(path)
            with patch("linuxwatch.os.readlink", side_effect=changed):
                self.assertFalse(linuxwatch.snapshot(self.root).rows)
        (self.task / "status").write_text(f"Uid: {self.uid} {self.uid+1} 0 0")
        self.assertFalse(linuxwatch.snapshot(self.root).rows)

    def test_procfs_local_requires_opt_in(self):
        self.table.write_bytes(self.table.read_bytes().replace(b"01010101", b"0100007F"))
        self.assertFalse(linuxwatch.snapshot(self.root).rows)
        row, = linuxwatch.snapshot(self.root, include_local=True).rows
        self.assertEqual(row[4], ("127.0.0.1", 443))

    def test_unconnected_udp_binding_separate_from_peers(self):
        self.table.unlink()
        udp = self.root / "self/net/udp"
        row = ("sl local_address rem_address inode\n"
               f"0: 00000000:0123 00000000:0000 07 000:000 00:00 00 {self.uid} 0 37\n")
        udp.write_text(row)
        self.assertFalse(linuxwatch.snapshot(self.root).bindings)
        result = linuxwatch.snapshot(self.root, include_local=True)
        self.assertEqual(result.binding_counts(), [["Codex", "udp4", 1]])
        self.assertFalse(result.rows)
        udp.write_text(row.replace("00000000:0000", "01010101:01BB"))
        result = linuxwatch.snapshot(self.root, include_local=True)
        self.assertEqual(len(result.rows), 1)
        self.assertFalse(result.bindings)
        udp.write_text(row)
        (self.task / "ns/net").unlink()
        self.assertFalse(linuxwatch.snapshot(self.root, include_local=True).bindings)

    def test_batch_revalidates_process_once_after_all_descriptors(self):
        (self.task / "fd/5").symlink_to("socket:[38]")
        line = self.table.read_text().splitlines()[1].replace(" 37", " 38").replace("0123", "0124")
        with self.table.open("a") as f:
            print(line, file=f)
        original = linuxwatch.identity
        with patch.object(linuxwatch, "identity", wraps=original) as check:
            sample = linuxwatch.snapshot(self.root)
            self.assertEqual(len(sample.rows), 2)
            self.assertEqual(check.call_count, 2)
        initial = original(self.task, self.uid, "net:[4]")
        for last in (None, PermissionError(), ProcessLookupError()):
            with patch.object(linuxwatch, "identity", side_effect=[initial, last]):
                sample = linuxwatch.snapshot(self.root)
                self.assertFalse(sample.rows)
                self.assertEqual(sample.denied + sample.unresolved, 2)

    def test_busy_udp_table_retries_only_initial_unseen_inodes_once(self):
        task = self.task
        (task / "fd/5").symlink_to("socket:[38]")
        (task / "fd/6").symlink_to("socket:[39]")
        sample = portable.Snapshot()
        owners = linuxwatch.holders(self.root, self.uid, "net:[4]", sample)
        header = b"sl local_address rem_address inode\n"
        def line(inode):
            return f"0: 0100007F:0123 01010101:01BB 07 000:000 00:00 00 {self.uid} 0 {inode}\n".encode()
        class ChangingTable(io.BytesIO):
            seeks = 0
            def seek(inner, offset):
                inner.seeks += 1
                self.assertEqual(inner.seeks, 1)
                inner.write(line(38) + line(400))  # only 38 has a known holder
                return super().seek(offset)
        for old, expected in ((line(37), 1), (line(37) + line(9) * 100, 2)):
            result = portable.Snapshot()
            with ChangingTable(header + old) as stream:
                linuxwatch.table(stream, "udp4", self.uid, owners, "net:[4]", result, True)
                self.assertEqual(stream.seeks, expected - 1)
            self.assertEqual(len(result.rows), expected)
            self.assertEqual(result.recovered_udp, expected - 1)
            self.assertFalse(result.unresolved)

    def test_duplicate_descriptors_recover_only_within_one_confirmed_process(self):
        for fd in range(5, 11):
            (self.task / f"fd/{fd}").symlink_to("socket:[37]")
        sample = portable.Snapshot()
        owners = linuxwatch.holders(self.root, self.uid, "net:[4]", sample)
        (before, aliases), = owners[37].items()
        self.assertEqual(len(aliases), 4)
        aliases[0].unlink()
        aliases[1].unlink()
        aliases[1].symlink_to("socket:[38]")

        def read():
            result = portable.Snapshot()
            with self.table.open("rb") as stream:
                linuxwatch.table(stream, "tcp4", self.uid, owners, "net:[4]", result, False)
            return result

        recovered = read()
        self.assertEqual((len(recovered.rows), recovered.changed_fds), (1, 0))
        with patch.object(linuxwatch, "identity", return_value=None):
            self.assertFalse(read().rows)
        owners[37][("another process",)] = aliases
        ambiguous = read()
        self.assertFalse(ambiguous.rows)
        self.assertEqual(ambiguous.unresolved, 1)
        owners[37] = {before: aliases}
        for fd in aliases[2:]:
            fd.unlink()
        lost = read()
        self.assertFalse(lost.rows)
        self.assertEqual(lost.changed_fds, 1)

    def test_descriptor_replacement_never_yields_a_destination(self):
        original = os.readlink
        for second in ("socket:[38]", FileNotFoundError()):
            reads = iter(["socket:[37]", second])
            def change(path):
                if path != self.task / "fd/4":
                    return original(path)
                target = next(reads)
                if isinstance(target, Exception):
                    raise target
                return target
            with patch("linuxwatch.os.readlink", side_effect=change):
                sample = linuxwatch.snapshot(self.root)
            self.assertFalse(sample.rows)
            self.assertEqual((sample.changed_fds, sample.unresolved), (1, 0))

    def test_reused_pid(self):
        original = linuxwatch.identity
        def changed(*args):
            before = original(*args)
            (self.task / "stat").write_text("313 (B) S " + "0 " * 18 + "457 0")
            return before
        with patch.object(linuxwatch, "identity", side_effect=changed):
            sample = linuxwatch.snapshot(self.root)
        self.assertFalse(sample.rows)
        self.assertEqual(sample.unresolved, 1)


class SampleMeasurementTests(unittest.TestCase):
    def test_miss_across_one_complete_sweep_fails(self):
        from verify_sampling import Trial
        trial = Trial(2, 100)
        trial.targets["tcp4", "127.0.0.1", 1234] = None
        trial.samples, trial.last = 2, 1
        trial.times = {("tcp4", 10): 1.5, ("tcp4", 11): .2}
        trial.held_intervals = {("tcp4", 10): (0., 1.5), ("tcp4", 11): (.9, 1.1)}
        trial.sweeps = [(1., 1.2)]
        trial.observed["tcp4", 10] = 1
        trial.event("STATUS", "Monitor", "", tcp_observations=7, tcp_readings=3)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(trial.report(), 0)
            trial.sweeps = [(1., 1.05)]
            self.assertEqual(trial.report(), 1)
        source = "Windows EStats" if os.name == "nt" else "Linux TCP_INFO"
        self.assertIn(f"{source} rows 3 of 7 | missing 4", out.getvalue())
        self.assertIn("missed across a complete sweep 1 of 2", out.getvalue())

    def test_lifetime_buckets_and_failure_statuses(self):
        from verify_sampling import Trial, bucket
        self.assertEqual([bucket(x) for x in (.009, .01, .1, .5, 1)],
                         ["<10", "10-99", "100-499", "500-999", "1000+"])
        trial = Trial(2, 100)
        trial.targets["tcp4", "127.0.0.1", 1234] = None
        trial.times = {("tcp4", 10): 1.5, ("tcp4", 11): .001}
        trial.observed["tcp4", 10] = 1
        trial.samples = 3
        trial.last = 1
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(trial.report(), 0)
            trial.event("GAP", "Monitor", "CANARY")
            self.assertEqual(trial.report(), 2)
            trial.native = {("tcp4", 10): 1}
            self.assertEqual(trial.report(), 1)
            trial.native["tcp4", 11] = 1
            trial.observed["tcp4", 10] += 1
            self.assertEqual(trial.report(), 1)
        self.assertNotIn("CANARY", out.getvalue())


class PortableTests(unittest.TestCase):
    def test_inherited_counters_stay_out_of_second_owner_totals(self):
        for platform in ("linux", "win32"):
            local = ("127.0.0.1", 1234)
            if platform == "linux":
                local = local, 98765432
            socket_id = b"PRIVATE" if platform == "linux" else 87654321
            first = ("Amp", (123456, 1, 7, 8) if platform == "linux" else (123456, 1))
            second = ("OpenCode", (123456, 1, 7, 9) if platform == "linux" else (234567, 2))
            frames, events = [], []
            for i, (owner, rx, tx) in enumerate(((first, 4, 3), (second, 11, 13), (second, 14, 18)), 1):
                row = (*owner, "tcp4", local, ("127.0.0.1", 5678), "cli")
                sample = portable.Snapshot(protocols={"tcp4": "sampled"}, rows={row},
                                           counters={row: (socket_id, rx, tx)}, counter_status="sampled")
                if platform == "win32":
                    sample.socket_ids[row] = socket_id
                frames.append((i, 1., 1., "stamp", 1., None, False, True, sample))
            stream = iter(frames + [None])
            def send(kind, app, detail, **fields):
                events.append(dict(event=kind, app=app, detail=detail, **fields))
            m = hw.Monitor(send, include_local=True)
            with patch.object(portable, "snapshots", return_value=contextlib.nullcontext(
                    (lambda: next(stream), None))), patch.object(portable.time, "monotonic", return_value=1.):
                portable.watch(m, platform, 0, hw.now)
            self.assertEqual(m.losses["owner discontinuity"], 1)
            self.assertEqual((m.initial["Amp"], m.initial_received["Amp"]), (3, 4))
            self.assertEqual((m.initial["OpenCode"], m.initial_received["OpenCode"]), (0, 0))
            self.assertEqual((m.traffic["OpenCode"], m.received["OpenCode"]), (5, 3))
            prior, later = [r for r in events if r["event"] == "FIRST"]
            self.assertNotEqual(prior["subject"]["process"], later["subject"]["process"])
            self.assertTrue(later["discontinuity"])
            for r in events:
                if r["app"] == "OpenCode" and r["event"] in ("PEER", "FIRST"):
                    self.assertTrue(r["counter_continuation"])
                    self.assertIsNone(r["first_sent"])
                    self.assertIsNone(r["first_received"])
            self.assertNotRegex(str(events), "PRIVATE|123456|234567|98765432|87654321")

    def test_no_handoff_across_reset_disappearance_or_reuse(self):
        for case in ("reset", "missing", "new socket", "new address", "new peer", "no ID"):
            m = hw.Monitor(lambda *args, **kw: None)
            tracker = hw.engine.SampledFlows(m)
            tracker.begin()
            tracker.observe("start", "Amp", (11, 1), "tcp4", "local", ("1.1.1.1", 443),
                            0, 3, "cli", socket_id=1)
            tracker.complete()
            if case == "reset":
                tracker.reset()
            elif case == "missing":
                tracker.begin()
                tracker.complete()
            tracker.begin()
            tracker.observe("end", "OpenCode", (12, 2), "tcp4", "other" if case == "new address" else "local",
                            ("1.1.1.1", 80 if case == "new peer" else 443), 0, 4, "cli",
                            socket_id={"new socket": 2, "no ID": None}.get(case, 1))
            tracker.complete()
            self.assertEqual(m.initial["OpenCode"], 4)
            self.assertFalse(m.losses)
            self.assertLessEqual(len(tracker.holders), 1)

    def test_bindings_only_report_changes_and_never_become_flows(self):
        sample = portable.Snapshot(protocols={"tcp4": "sampled"}, binding_status={"udp4": "sampled"})
        sample.bindings["OpenCode", 87991, "udp4"] = 2
        sample.bindings["OpenCode", 87992, "udp4"] = 1
        missing = portable.Snapshot(protocols={"tcp4": "sampled"},
                                    binding_status={"udp4": "permission denied"})
        for local in (True, False):
            records = []
            def send(kind, app, detail, **fields):
                records.append(dict(event=kind, source="sampled", detail=detail, **fields))
            monitor = hw.Monitor(send, include_local=local)
            frames = iter([(i, 1., 1., "stamp", 1., None, False, True, snap) for i, snap in
                           enumerate((sample, sample, missing, sample), 1)] + [None])
            with patch.object(portable, "snapshots", return_value=contextlib.nullcontext(
                    (lambda: next(frames), None))), patch.object(portable.time, "monotonic", return_value=1.):
                portable.watch(monitor, "win32", 0, hw.now)
            self.assertFalse(monitor.observations)
            self.assertFalse(monitor.traffic)
            self.assertNotIn("8799", str(records))
            self.assertTrue(any("udp4 bindings permission denied" in row["detail"] for row in records))
            bound = [["OpenCode", "udp4", 3]]
            self.assertEqual([row["udp_bindings"] for row in records if "udp_bindings" in row],
                             [bound, [], bound] if local else [])
            health = reports.CaptureHealth()
            for row in records:
                health.record(row)
            self.assertEqual(health.peak.get("OpenCode udp4 bindings without peer, sends unknown"),
                             3 if local else None)
            for invalid in (bound * 2, [["CANARY", "udp4", 1]], [["Amp", "tcp4", 5]],
                            [["Amp", "udp6", True]], [["Amp", "udp6", -1]]):
                with self.assertRaises(ValueError):
                    health.record(dict(event="STATUS", source="sampled", udp_bindings=invalid))

    def test_exact_cursor_and_grok_images_not_shared_launchers(self):
        versions = "/home/test/.local/share/cursor-agent/versions/"
        downloads = "/home/test/.grok/downloads/"
        for identify, platform in ((hw.classify, "macos"), (linuxwatch.candidate, "linux")):
            for path, app in (("/bin/cursor", "Cursor"), ("/bin/cursor-agent", "Cursor"),
                              ("/bin/grok", "Grok"), (versions + "2026.12.29-c9d2c23/cursor-agent", "Cursor"),
                              (versions + "2026.12.29-c9d2c23/node", "Cursor"),
                              (downloads + f"grok-{platform}-x86_64", "Grok"),
                              (downloads + f"agent-host-0.2.10-{platform}-aarch64", "Grok")):
                self.assertEqual(identify(path), app, path)
                replay = app if path.endswith(("/cursor", "/cursor-agent", "/grok")) else None
                self.assertEqual(hw.classify(path, replay=True), replay, path)
            for path in ("/bin/agent", "/bin/agent-host", "/bin/node", "/bin/Electron", "/bin/cursor-agent-old",
                         "/bin/notgrok", "/bin/grok --help", "/bin/node cursor-agent", "/bin/agent grok",
                         versions + "2026.12.29-c9d2c23/agent", versions + "2026.12.29-c9d2c23/sub/node",
                         versions + "2026.12.29-z9d2c23/node", versions + "other/node",
                         downloads + f"agent-host-1.2-{platform}-x86_64", downloads + "grok-other-x86_64",
                         downloads + f"grok-{platform}-x86_64.bak", downloads + f"grok-{platform}-arm64",
                         downloads + f"sub/grok-{platform}-x86_64", f"/bin/grok-{platform}-x86_64"):
                self.assertIsNone(identify(path), path)
                self.assertIsNone(hw.classify(path, replay=True), path)

    def test_exclusions(self):
        self.assertIsNone(hw.scoped_peer("::ffff:127.0.0.1", 443))
        self.assertEqual(hw.scoped_peer("::ffff:127.0.0.1", 443, True), ("127.0.0.1", 443))
        for ip in ("::", "0.0.0.0", "224.1.2.3", "ff02::1"):
            self.assertIsNone(hw.scoped_peer(ip, 443, True))
        for candidate in (hw.classify, linuxwatch.candidate):
            base = "/test/.local/share/claude/versions/"
            self.assertEqual(candidate(base + "2.1.234"), "Claude")
            for name in ("2.1", "2..3", "2.1.3.dev", "sub/1.2.3", "1.2.3\n", "ClaudeNotes", "１.2.3"):
                self.assertIsNone(candidate(base + name))
        self.assertIsNone(hw.classify(base + "2.1.234", replay=True))
        self.assertIsNone(linuxwatch.candidate("/bin/ClaudeNotes"))
        self.assertIsNone(linuxwatch.candidate("/tmp/language_server"))
        self.assertEqual(linuxwatch.candidate("/bin/agy"), "Antigravity")
        self.assertEqual(linuxwatch.candidate("/bin/opencode"), "OpenCode")
        self.assertEqual(hw.classify("/home/user/.opencode/bin/opencode"), "OpenCode")
        self.assertIsNone(hw.classify("opencode-helper", replay=True))
        self.assertEqual(hw.classify("opencode", replay=True), "OpenCode")
        self.assertIsNone(hw.classify("/.opencode/bin/node"))

    def test_local_scope_reaches_only_the_requested_watch(self):
        for platform in ("linux", "win32"):
            for local in (True, False):
                args = ["hw", "--backend", "sampled", "--seconds", "1"]
                if local:
                    args.append("--include-local")
                endpoint = ("127.0.0.1", 2390)
                key = (endpoint, 55) if platform == "linux" else endpoint
                sample = portable.Snapshot(protocols={"tcp4": "sampled"})
                sample.rows.add(("OpenCode", (101, 8), "tcp4", key, ("1.1.1.1", 443), "cli"))
                with patch.object(sys, "platform", platform), patch.object(sys, "argv", args), \
                        patch.object(portable, "collect", return_value=sample) as collect, \
                        patch.object(portable.engine, "interrupts") as interrupts, \
                        contextlib.redirect_stdout(io.StringIO()) as out:
                    interrupts.return_value.__enter__.return_value.side_effect = iter([False] + [True] * 10)
                    self.assertEqual(hw.main(), 0)
                collect.assert_called_once_with(platform, local)
                self.assertEqual("local peers included" in out.getvalue(), local)
                self.assertNotIn("2390", out.getvalue())

    def test_sleep_wall_and_unavailable_clocks(self):
        clock = hw.engine.WatchClock()
        ticks = iter((0, 1, 2, 3, 4))
        awake = iter((0, 1, 1.3, 2.3, 3.3))
        clock.timers = (lambda: next(ticks) * 10**9, lambda: next(awake) * 10**9)
        with patch("time.time_ns", side_effect=[t * 10**9 for t in (10, 11, 12, 25, 26)]):
            self.assertIsNone(clock.sample())
            self.assertIsNone(clock.sample())
            slept = clock.sample()
            self.assertEqual(slept["reason"], "possible sleep or resume")
            self.assertEqual(slept["sleep_change_ms"], 700)
            self.assertEqual(clock.sample()["wall_shift_ms"], 12000)
            self.assertIsNone(clock.sample())
        clock.timers = None
        with patch("time.monotonic_ns", return_value=0), patch("time.time_ns", return_value=0):
            clock.sample()
            self.assertIsNone(clock.sample())

    def test_clock_change_inside_sweep_discards_snapshot(self):
        calls = []
        def collect(*args):
            calls.append(1)
            sample = portable.Snapshot(protocols={"tcp4": "sampled"})
            sample.rows.add(("Amp", (11, 22), "tcp4", ("127.0.0.1", 333),
                             ("1.1.1.1", 444 if len(calls) == 2 else 443), "cli"))
            return sample
        def pause(stop, delay):
            if len(calls) == 3:
                stop.set()
        records = []
        def send(kind, app, message, **fields):
            records.append(dict(kind=kind, **fields))
        gap = dict(reason="wall clock jump", wall_shift_ms=5000, missing_flows=None)
        for platform in ("linux", "win32"):
            calls.clear()
            records.clear()
            with patch.object(portable, "collect", side_effect=collect), \
                    patch.object(portable, "pause", pause), \
                    patch.object(hw.engine, "WatchClock") as factory:
                factory.return_value.wall = 10
                factory.return_value.sample.side_effect = [None, None, None, gap, None, None]
                portable.watch(hw.Monitor(send), platform, 0, hw.now)
            first = [r for r in records if r["kind"] == "FIRST"]
            self.assertEqual([(r["port"], r["interval"]) for r in first], [(443, 1), (443, 2)])
            self.assertEqual([r.get("wall_shift_ms") for r in records if r["kind"] == "GAP"], [5000])
            self.assertTrue(any(r["kind"] == "RECOVER" and r["interval"] == 2 for r in records))

    def test_stale_source_splits_lifetimes_and_recovers(self):
        stale = threading.Event()
        events = []
        sample = portable.Snapshot(protocols={"tcp4": "sampled"})
        sample.rows.add(("Amp", (11, 22), "tcp4", ("127.0.0.1", 333), ("1.1.1.1", 443), "cli"))
        def receive(kind, app, detail, **fields):
            events.append((kind, fields))
            if kind == "GAP":
                stale.set()
        polls = []
        def collect(*args):
            if polls and not stale.wait(2):
                raise RuntimeError
            polls.append(1)
            return sample
        def pause(stop, delay):
            if len(polls) >= 2:
                stop.set()
        with patch.object(portable, "collect", side_effect=collect), \
                patch.object(portable, "STALE", 0.02), patch.object(portable, "pause", pause):
            portable.watch(hw.Monitor(receive), "win32", 0, hw.now)
        first = [fields for kind, fields in events if kind == "FIRST"]
        self.assertEqual([fields["interval"] for fields in first], [1, 2])
        self.assertEqual([fields["flow"] for fields in first], [1, 2])
        gap, = [f for k, f in events if k == "GAP"]
        self.assertEqual(gap["interrupted"], 1)
        self.assertIsNotNone(gap["last_sample"])
        self.assertIsNone(gap["missing_flows"])
        self.assertIn("RECOVER", [k for k, _ in events])
        self.assertEqual([f["coverage"]["collector"]["status"] for k, f in events
                          if k == "STATUS"], ["sampled", "unavailable", "sampled", "sampled"])

    def test_timeout_and_exception_are_bounded_and_redacted(self):
        for failure in (True, False):
            release = threading.Event()
            messages = []
            def collect(*args):
                if failure:
                    raise PermissionError("CANARY")
                release.wait(2)
                return portable.Snapshot(protocols={"tcp4": "sampled"})
            def receive(kind, app, detail, **fields):
                messages.append((kind, detail, fields))
                if kind == "GAP" and "stopped" in detail:
                    release.set()
            with patch.object(portable, "collect", side_effect=collect), \
                    patch.object(portable, "TIMEOUT", .15), patch.object(portable, "STALE", .05):
                with self.assertRaises(hw.engine.Unavailable):
                    portable.watch(hw.Monitor(receive), "linux", 0, hw.now)
            self.assertTrue(release.is_set())
            self.assertNotIn("CANARY", str(messages))
            self.assertNotIn("LIVE", str(messages))
            self.assertIn("permission denied" if failure else "timed out", str(messages))
            self.assertFalse(any(t.name == "socket-sampler" for t in threading.enumerate()))

    def test_slow_terminal_reports_exact_discard_count(self):
        printing, full = threading.Event(), threading.Event()
        events, polls = [], []
        def collect(*args):
            polls.append(1)
            return portable.Snapshot(protocols={"tcp4": "sampled"})
        def pause(stop, delay):
            if len(polls) == 1:
                if not printing.wait(2):
                    raise RuntimeError
            if len(polls) == 6:
                stop.set()
                full.set()
        def receive(kind, app, detail, **fields):
            if not printing.is_set() and kind == "STATUS":
                printing.set()
                self.assertTrue(full.wait(2))
            events.append((kind, fields))
        with patch.object(portable, "collect", side_effect=collect), \
                patch.object(portable, "pause", pause):
            portable.watch(hw.Monitor(receive), "linux", 0, hw.now)
        self.assertEqual([f["dropped_samples"] for _, f in events if "dropped_samples" in f], [2])
        final = events[-1][1]
        self.assertEqual(final["sample"], 4)
        self.assertEqual(final["losses"], {"dropped sample": 2})
        self.assertEqual(final["interval"], 2)

    def test_unavailable_and_refused(self):
        with patch.object(portable, "collect", return_value=portable.Snapshot()), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(portable.probe("linux"), 1)
            self.assertNotIn("nettop", out.getvalue())
        for args in (["--scan"], ["--chrome-default"],
                     ["--include-local", "--scan"], ["--fields"], ["--prepare"]):
            with patch.object(sys, "platform", "linux"), patch.object(sys, "argv", ["hw", *args]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                hw.main()

    @unittest.skipIf(os.name == "nt", "uses POSIX report path")
    def test_watch_review_and_pin(self):
        sample = portable.Snapshot(protocols={"tcp4": "sampled", "tcp6": "permission denied"})
        sample.rows.add(("Claude", (10, 11), "tcp4", ("CANARY", 999), ("1.1.1.1", 443),
                         "Linux executable candidate"))
        clock = [1]
        def pause(stop, seconds):
            clock[0] += seconds
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
            saved, pin = Path(d).resolve() / "report", Path(d).resolve() / "pin"
            with patch.object(sys, "platform", "linux"), \
                    patch.object(sys, "argv", ["hw", "--seconds", "3", "--save", str(saved)]), \
                    patch.object(portable, "collect", side_effect=[sample, sample,
                        portable.Snapshot(protocols={"tcp4": "sampled", "tcp6": "sampled"})]), \
                    patch.object(portable.time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(portable, "pause", side_effect=pause), \
                    patch.object(hw, "Evidence", side_effect=AssertionError):
                self.assertEqual(hw.main(), 0)
            rows = list(reports.read(saved))
            first, = [r for r in rows if r["event"] == "FIRST"]
            self.assertIsNone(first["first_sent"])
            self.assertIsNone(first["direction"])
            self.assertEqual(first["time_basis"], "sample completion")
            self.assertEqual(sum(r["event"] == "END" for r in rows), 1)
            self.assertFalse(any(r["event"] == "TRANSFER" for r in rows))
            self.assertIn("RECOVER", out.getvalue())
            reports.review(saved, pin)
            self.assertNotIn("CANARY", saved.read_text() + pin.read_text() + out.getvalue())
            self.assertIn("growth | sent unknown", out.getvalue())
