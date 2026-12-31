"""Accounting and redaction checks for the macOS desktop measurement."""
import contextlib
import io
import unittest
from unittest.mock import Mock, patch

import diagnostics
from verify_idle import Meter, Sample, assessment, rate, summary


class IdleTests(unittest.TestCase):
    def test_darwin_counter_layout(self):
        def usage(pid, flavor, buf):
            self.assertEqual((pid, flavor), (42, 2))
            buf._obj[:] = range(20)
            return 0

        meter = Meter.__new__(Meter)
        meter.scale = .5
        meter.lib = Mock(proc_pid_rusage=usage)
        self.assertEqual(meter.usage(42), (2.5, 12.5, 8))

    def test_reaped_child_and_retry(self):
        meter = Meter.__new__(Meter)
        meter.pid = 1
        meter.children = Mock(side_effect=[[2, 3], [2], [2], [2]])
        meter.usage = Mock(side_effect=[(1, 0, 10), (2, 0, 20), (3, 2, 100),
                                        (1, 0, 10), (3, 2, 100)])
        with patch("verify_idle.os.getloadavg", return_value=(2,), create=True):
            s = meter.sample()
        self.assertEqual((s.cpu, s.rss, s.count), (6, 110, 1))

    def test_bad_measurements(self):
        start = Sample(0, 1, 2, 20, 1, 0)
        for end in (start, Sample(1, 4, 1, 20, 1, 0), Sample(1, 2, 2, 20, 0, 0)):
            with self.assertRaises(RuntimeError):
                summary([start, end])
        self.assertEqual(rate(start, Sample(10, 2, 4, 20, 1, 0)), 30)

    def test_thresholds_and_no_raw_details(self):
        samples = [Sample(t, t*.001, t*.002, 110 << 20, 2, 2) for t in range(601)]
        health = dict(gaps=0, unresolved=0, omitted=0)
        data = dict(peers=[], notices=[], checks={k: {"state": "checked"} for k in diagnostics.BASE})
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(assessment(samples, 0, health, data, True), 0)
            self.assertEqual(assessment(samples[:1]+samples[4:], 0, health, data, True), 2)
            samples[-1] = Sample(600, 4, 2, 110 << 20, 2, 2)
            self.assertEqual(assessment(samples, 0, health, data, True), 1)
            samples[-1] = Sample(600, 1, 2, 150 << 20, 2, 2)
            self.assertEqual(assessment(samples, 0, health, data, True), 1)
            data["checks"] = {}
            self.assertEqual(assessment(samples, 0, health, data, True), 2)
            data["notices"] = [("time", "Gap", "Peer first seen over 5s private-canary")]
            self.assertEqual(assessment(samples[:17], 0, dict(health, gaps=1), data, True), 2)
        self.assertIn("late first sighting", out.getvalue())
        self.assertNotIn("private-canary", out.getvalue())
