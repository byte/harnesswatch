"""Writer failures, privacy boundary and collector isolation. No native sockets."""
from contextlib import closing
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from activity_archive import Archive
from activity_recording import Recording
from dashboard_model import Session


class RecordingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "activity.hwa"
        self.watch = Session()
        self.watch.begin_history()

    def open(self, create=True):
        job = Recording(self.watch, self.path, create)
        self.addCleanup(job.close)
        self.wait(job, "Recording" if create else "Review")
        return job

    def wait(self, job, state):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if job.status()[0] == state:
                return
            time.sleep(0.01)
        self.fail(job.status()[0])

    def observe(self, number):
        self.watch.record(dict(source="events", time="2027-01-01T00:00:00Z", event="FIRST", app="OpenCode",
                               ip="127.0.0.1", port=number, protocol="tcp4", first_sent=500, flow=number,
                               detail="private canary", destination={"service": "sensitive alias"}))

    def test_recording_survives_clock_correction_and_reopens(self):
        with patch("activity.time.time", return_value=200) as clock:
            job = self.open()
            self.observe(1)
            clock.return_value = 198
            self.observe(2)
            self.assertTrue(job.close())
            with closing(Archive(self.path)) as file:
                self.assertEqual([(r.peer[2], r.second) for r in file.rows()], [(1, 200), (2, 200)])

    def test_consent_boundaries_and_shutdown_flush(self):
        self.observe(1)
        job = self.open()
        self.observe(2)
        job.stop()
        self.observe(3)
        self.wait(job, "Review")
        self.assertTrue(job.close())
        job = self.open(False)
        self.observe(4)
        self.assertTrue(job.start())
        self.observe(5)
        self.assertTrue(job.close())
        self.assertIsNone(self.watch.history.sink)
        with closing(Archive(self.path)) as file:
            rows = list(file.rows())
            self.assertEqual([r.peer[2] for r in rows], [2, 5])
            self.assertTrue(all(r.sent is None for r in rows))
            self.assertNotEqual(rows[0].watch, rows[1].watch)
        self.assertNotIn(b"canary", self.path.read_bytes())
        self.assertNotIn(b"sensitive", self.path.read_bytes())

    @unittest.skipUnless(os.name == "posix", "POSIX mode and link tests")
    def test_idle_recording_detects_mode_change_without_waiting_for_traffic(self):
        job = self.open()
        self.path.chmod(0o400)
        self.wait(job, "Failed")
        self.assertEqual(job.status()[3], "PermissionError")
        self.assertIsNone(self.watch.history.sink)
        self.observe(2)
        self.assertEqual(len(self.watch.history_snapshot()[1]), 1)
        self.assertFalse(self.watch.stop.is_set())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o400)

    @unittest.skipUnless(os.name == "posix", "POSIX mode and link tests")
    def test_cached_review_discards_graph_on_new_hard_link(self):
        job = self.open()
        self.observe(1)
        job.stop()
        self.wait(job, "Review")
        deadline = time.monotonic() + 3
        while job.status((None, 15, 100))[2] is None:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        saved = self.path.read_bytes()
        os.link(self.path, self.path.with_name("alias"))
        self.wait(job, "Failed")
        self.assertEqual(job.status()[2:], (None, "PermissionError"))
        self.assertFalse(job.start())
        self.assertEqual(self.path.read_bytes(), saved)

    def test_stalled_disk_does_not_take_session_lock_or_lose_stop_boundary(self):
        entered = threading.Event()
        release = threading.Event()
        original = Archive.append

        def stall(file, batch):
            entered.set()
            if not release.wait(3):
                raise TimeoutError
            original(file, batch)

        with patch.object(Archive, "append", stall):
            job = self.open()
            try:
                self.assertTrue(entered.wait(2))
                self.assertTrue(self.watch.lock.acquire(timeout=0.5))
                self.watch.lock.release()
                for number in range(1, 101):
                    self.observe(number)
                job.stop()
                self.observe(101)
                self.assertEqual(len(self.watch.snapshot()["peers"]), 101)
            finally:
                release.set()
            self.wait(job, "Review")
            self.assertEqual(job.status()[1][1], 100)

    def test_queue_saturation_is_visible_and_never_stops_observation(self):
        job = self.open()
        with self.watch.lock:
            job.pending.dropped += 1
        job.stop()
        self.wait(job, "Failed")
        self.assertEqual(job.status()[3], "BufferError")
        self.assertIsNone(self.watch.history.sink)
        self.observe(4)
        self.assertIsNone(self.watch.code)

    def test_disk_full_stops_only_persistence_and_omits_error_text(self):
        job = self.open()
        with patch.object(Archive, "write", side_effect=OSError("private canary")):
            self.observe(1)
            job.stop()
            self.wait(job, "Failed")
        self.assertEqual(job.status()[3], "OSError")
        self.assertIsNone(self.watch.history.sink)
        self.observe(2)
        self.assertEqual(len(self.watch.history_snapshot()[1]), 2)
        self.assertFalse(self.watch.stop.is_set())
        self.assertNotIn("canary", repr(job.status()))
