"""Offline adapter fixtures. Never count these as native observation evidence."""
import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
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
    def test_exclusions(self):
        self.assertIsNone(hw.scoped_peer("::ffff:127.0.0.1", 443))
        self.assertEqual(hw.scoped_peer("::ffff:127.0.0.1", 443, True), ("127.0.0.1", 443))
        for ip in ("::", "0.0.0.0", "224.1.2.3", "ff02::1"):
            self.assertIsNone(hw.scoped_peer(ip, 443, True))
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
                        patch.object(portable.time, "sleep"), \
                        patch.object(portable.engine, "interrupts") as interrupts, \
                        contextlib.redirect_stdout(io.StringIO()) as out:
                    interrupts.return_value.__enter__.return_value.side_effect = [False, True, True]
                    self.assertEqual(hw.main(), 0)
                collect.assert_called_once_with(platform, local)
                self.assertEqual("local peers included" in out.getvalue(), local)
                self.assertNotIn("2390", out.getvalue())

    def test_unavailable_and_refused(self):
        with patch.object(portable, "collect", return_value=portable.Snapshot()), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(portable.probe("linux"), 1)
            self.assertNotIn("nettop", out.getvalue())
        for args in (["--backend", "events"], ["--scan"], ["--chrome-default"],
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
        def sleep(seconds):
            clock[0] += seconds
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
            saved, pin = Path(d).resolve() / "report", Path(d).resolve() / "pin"
            with patch.object(sys, "platform", "linux"), \
                    patch.object(sys, "argv", ["hw", "--seconds", "3", "--save", str(saved)]), \
                    patch.object(portable, "collect", side_effect=[sample, sample,
                        portable.Snapshot(protocols={"tcp4": "sampled", "tcp6": "sampled"})]), \
                    patch.object(portable.time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(portable.time, "sleep", side_effect=sleep), \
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
