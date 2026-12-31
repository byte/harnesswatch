import contextlib
import io
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import engine
import harnesswatch as hw
import linuxevents as events
import reports


def frame(addr="1.1.1.1", app=5):
    return f"E {app} 123456 77777777 88888888 {time.monotonic_ns()} 4 17 47891 443 {addr}"


class LinuxEventsTests(unittest.TestCase):
    def read(self, *chunks):
        proc = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(), wait=lambda **kw: 0)
        proc.stdout.fileno = lambda: 11
        with patch.object(events.select, "select", return_value=([11], [], [])), \
                patch.object(events.os, "read", side_effect=[*chunks, b""]):
            return list(events.feed(proc, 0, lambda: True, False))

    def test_framing_and_overflow_delta(self):
        seq = self.read(b"R\n", b"P 1", b"1 1\nP 11 1\nP 14 1\nEND\n")
        self.assertEqual([(x["reason"], x["count"]) for x in seq if x["kind"] == "gap"],
                         [("Linux ring overflow", 11), ("Linux target incomplete", 1),
                          ("Linux ring overflow", 3)])

    def test_incomplete_or_untrusted_stream_fails_closed(self):
        for chunks in ((), (b"R\n",), (b"CANARY\n",), (b"R\n", b"P 3 1\nP 2 1\nEND\n"),
                       (b"R\n", b"END\nX\n"), (b"R\n", b"X"*257),
                       (b"R\n", (frame(app=6) + "\nEND\n").encode()),
                       (b"R\n", (frame("::1") + "\nEND\n").encode())):
            with self.assertRaises(engine.Unavailable) as exc:
                self.read(*chunks)
            self.assertNotIn("CANARY", str(exc.exception))

    def test_public_default_and_mapped_address(self):
        parts = frame().replace(" 4 17 ", " 6 17 ").replace("1.1.1.1", "::ffff:127.0.0.1").split()
        self.assertIsNone(events.target(parts, False))
        record = events.target(parts, True)
        self.assertEqual((record["ip"], record["protocol"], record["local_port"]), ("127.0.0.1", "udp4", 47891))
        self.assertEqual(events.coverage(["udp4"], True)["tcp6"]["status"], "untested")
        self.assertEqual(events.coverage(["udp4"], True)["bytes"]["status"], "unavailable")

    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_untrusted_installation(self):
        path = Path("/trusted/observer")
        for uid, mode in [(0, stat.S_IFLNK | 0o755), (1, stat.S_IFREG | 0o755),
                          (0, stat.S_IFREG | 0o775), (0, stat.S_IFREG | 0o4755)]:
            with patch.object(Path, "lstat", autospec=True, side_effect=lambda p: (
                    SimpleNamespace(st_uid=uid, st_mode=mode) if p == path else
                    SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755))):
                self.assertFalse(events.trusted(path))

    def test_no_silent_fallback(self):
        for args in ([], ["--capabilities"]):
            with patch.object(sys, "platform", "linux"), \
                    patch.object(sys, "argv", ["hw", "--backend", "events", *args]), \
                    patch.object(os, "getuid", return_value=1000, create=True), \
                    patch.object(os, "geteuid", return_value=1000, create=True), \
                    patch.object(events, "trusted", side_effect=PermissionError("CANARY")), \
                    patch("portable.watch", side_effect=AssertionError), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(hw.main(), 1)
            self.assertNotIn("CANARY", out.getvalue())
            self.assertNotIn("LIVE", out.getvalue())
            self.assertIn("unavailable", out.getvalue())

    @unittest.skipIf(os.name == "nt", "POSIX report path")
    def test_grouped_private_report_and_review(self):
        with tempfile.TemporaryDirectory() as folder:
            saved = Path(folder).resolve() / "report"
            pin = saved.with_name("pin")
            share = saved.with_name("share")
            items = [dict(kind="ready"), events.target(frame().split(), False),
                     events.target(frame().split(), False), dict(kind="gap", reason="Linux ring overflow", count=3)]
            items[2]["lifetime"] = (123456, 77777778, 88888888)
            with patch.object(sys, "platform", "linux"), \
                    patch.object(sys, "argv", ["hw", "--backend", "events", "--save", str(saved)]), \
                    patch.object(events, "helper", return_value=contextlib.nullcontext()), \
                    patch.object(events, "feed", return_value=iter(items)), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(hw.main(), 0)
            self.assertEqual(out.getvalue().count("TARGET"), 1)
            self.assertIn("2 outbound attempts", out.getvalue())
            rows = [r for r in reports.read(saved) if r["event"] == "TARGET"]
            self.assertEqual([r["subject"]["process"] for r in rows], [1, 2])
            for row in rows:
                self.assertTrue({"pid", "lifetime", "inode", "local_port", "flow", "first_sent"}.isdisjoint(row))
                self.assertEqual(row["outcome"], "unknown")
            with contextlib.redirect_stdout(io.StringIO()) as review:
                reports.review(saved, pin)
                reports.review(saved, share=share)
            self.assertIn("Linux ring drops 3", review.getvalue())
            self.assertIn("Linux outbound | bytes and delivery unknown", review.getvalue())
            self.assertNotIn("1.1.1.1", share.read_text())
            self.assertIn("OpenCode", pin.read_text())
            for bad in (dict(outcome="permitted"), dict(sent_delta=1), dict(direction="inbound")):
                with patch.object(reports, "read", return_value=[dict(rows[0], **bad)]):
                    with self.assertRaises(ValueError):
                        reports.review(saved)
