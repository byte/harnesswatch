"""Timing, identity and output safety of the passive macOS comparison."""
from contextlib import redirect_stdout
from io import StringIO
import os
import sys
import unittest
from unittest.mock import patch

import verify_apps as check


class ClientIdentityTests(unittest.TestCase):
    def test_verifiers_reject_unavailable_client_identity(self):
        import verify_exit
        import verify_proxy
        with patch("verify_apps.ctypes.CDLL"), patch("verify_apps.process_identity", return_value=None):
            for verifier in (verify_exit, verify_proxy):
                with self.assertRaisesRegex(RuntimeError, "identity unavailable"):
                    verifier.identity(os.getpid())

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS libproc")
    def test_verifiers_observe_matching_live_lifetime(self):
        import verify_exit
        import verify_proxy
        current = verify_exit.identity(os.getpid())
        self.assertGreater(current[0], 0)
        self.assertEqual(verify_proxy.identity(os.getpid()), current)


class PassiveComparisonTests(unittest.TestCase):
    def setUp(self):
        self.trace = check.Trace()
        self.trace.record(dict(kind="pulse", callbackNs=100))
        image = "12345678-1111-2222-3333-444444444444"
        self.key = ("Codex", 5, 54321, image, 12345, "1.1.1.1", 443)
        self.owner = dict(app="Codex", birth=5, process=54321, image=image,
                          component="cli", version="PRIVATE-CANARY")
        self.row = dict(kind="flow", owner=self.owner, id=1, ip=self.key[5],
                        port=443, local=12345, proto="TCP", state="Established", callbackNs=10)
        self.sample = check.Sample(20, 30, {self.key: "cli"})

    def result(self, *samples):
        with patch.object(check, "APPS", ("Codex",)), redirect_stdout(StringIO()) as out:
            status = check.assess(1, self.trace, samples, len(samples), 0)
        text = out.getvalue()
        for value in ("PRIVATE", self.key[3], self.key[5], "12345", "54321"):
            self.assertNotIn(value, text)
        return status, text

    def test_an_earlier_match_cannot_cover_a_later_snapshot(self):
        self.trace.record(self.row)
        self.trace.record(dict(self.row, callbackNs=16))
        self.assertEqual(self.result(self.sample)[0], 0)
        self.trace.record(dict(kind="end", id=1, callbackNs=31))
        self.trace.record(dict(self.row, id=2, callbackNs=70))
        status, text = self.result(self.sample, check.Sample(40, 50, self.sample.sockets))
        self.assertEqual(status, 1)
        self.assertIn("outside window", text)
        self.assertIn("matched 0/1", text)

    def test_owner_break_close_and_replacement_end_the_window(self):
        for ending in (dict(kind="owner_changed", id=1), dict(self.row, state="Closed"),
                       dict(self.row, port=80)):
            self.trace = check.Trace()
            self.trace.record(self.row)
            self.trace.record(dict(ending, callbackNs=15))
            self.assertEqual(self.trace.compare(self.key, "cli", 16, 20)[0], "outside window")

    def test_shared_host_cannot_establish_cli_coverage(self):
        self.trace.record(dict(self.row, owner=dict(self.owner, component="shared-host")))
        self.assertEqual(self.result(self.sample)[0], 1)
        status, text = self.result(check.Sample(20, 30, {self.key: "shared-host"}))
        self.assertEqual(status, 2)
        self.assertIn("shared host only", text)

    def test_ambiguous_or_uncovered_windows_are_inconclusive(self):
        self.trace.record(self.row)
        self.assertEqual(self.result(check.Sample(80, 110, self.sample.sockets))[0], 2)
        self.trace.record(dict(self.row, id=2, callbackNs=25))
        self.assertEqual(self.result(self.sample)[0], 2)
        self.assertEqual(self.result(check.Sample(5, 8, self.sample.sockets), check.Sample(100, 150, {}))[0], 1)

    def test_missing_image_and_quiet_processes_do_not_pass(self):
        key = (*self.key[:3], None, *self.key[4:])
        self.trace.record(dict(self.row, owner=dict(self.owner, image="0" * 32)))
        self.assertEqual(self.result(check.Sample(11, 15, {key: "cli"}))[0], 2)
        self.assertIn("no comparable public TCP", self.result(check.Sample(1, 2, {}, present=("Codex",)))[1])
        self.assertIn("no stable process", self.result(check.Sample(1, 2, {}))[1])
