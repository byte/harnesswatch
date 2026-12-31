import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

import harnesswatch as hw


def level_table(key):
    # Single uncompressed entry and index block with one restart each.
    def block(k, v):
        blob = bytes([0, len(k), len(v)]) + k + v + bytes(4) + b"\x01\0\0\0"
        return blob + bytes(5), len(blob)
    data, size = block(key, b"")
    index, length = block(b"x", bytes([0, size]))
    footer = bytes([0, 0, len(data), length]) + bytes(36)
    return data + index + footer + bytes.fromhex("57fb808b247547db")


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.events = []
        self.reader = hw.Evidence(self.home, lambda *a, **kw: self.events.append(a))
        self.addCleanup(self.reader.close)

    def test_diagnostic_health_preserves_last_success_across_denial_and_recovers(self):
        import diagnostics
        from unittest.mock import patch
        log = self.home / ".cache/amp/logs/cli.log"
        log.parent.mkdir(parents=True)
        log.touch()
        logs = self.reader.readers()[0]
        health = self.reader.health
        self.assertEqual(diagnostics.capability(health.snapshot())["status"], "untested")
        with patch("diagnostics.time.monotonic", return_value=10):
            logs()
            self.assertEqual(health.snapshot()["Amp log"]["state"], "checked")
            self.assertEqual(health.snapshot()["Claude log"]["state"], "unavailable")
        with patch("diagnostics.time.monotonic", return_value=18), \
                patch("localfiles.metadata", side_effect=PermissionError("PRIVATE")):
            logs()
            rows = health.snapshot()
            self.assertEqual(rows["Amp log"], dict(state="permission denied",
                                                  last_attempt_s=0, last_success_s=8))
            self.assertEqual(diagnostics.capability(rows)["status"], "permission denied")
            self.assertIn("Amp log permission denied", diagnostics.summary(rows))
            self.assertNotIn("PRIVATE", str(self.events) + str(rows))
        with patch("diagnostics.time.monotonic", return_value=20):
            logs()
            self.assertEqual(health.snapshot()["Amp log"]["state"], "checked")
        with patch("diagnostics.time.monotonic", return_value=36):
            self.assertEqual(health.snapshot()["Amp log"]["state"], "stale")
            self.assertEqual(health.snapshot(["logs"])["Amp log"]["state"], "incomplete")

    def test_partial_storage_scan_does_not_refresh_success(self):
        folder = self.reader.claude / "Local Storage/leveldb"
        folder.mkdir(parents=True)
        (folder / "0.ldb").write_bytes(b"bad")
        self.reader.poll()
        row = self.reader.health.snapshot()["Claude storage"]
        self.assertEqual(row["state"], "unavailable")
        self.assertIsNone(row["last_success_s"])
        self.assertIsNotNone(row["last_attempt_s"])

    def test_linked_evidence_and_fifo_are_skipped_then_recover(self):
        log = self.home / ".cache/amp/logs/cli.log"
        log.parent.mkdir(parents=True)
        target = self.home / "CANARY"
        target.write_text('{"message":"Failed to send telemetry"}\n')
        log.symlink_to(target)
        self.reader.logs()
        log.unlink()
        os.mkfifo(log)
        self.reader.logs()
        log.unlink()
        log.write_bytes(target.read_bytes())
        self.reader.logs()
        self.assertEqual([a[0] for a in self.events if a[1] == "Amp"], ["HISTORY"])
        self.assertNotIn("CANARY", str(self.events))
        self.assertEqual([a[0] for a in self.events if a[2].startswith("Amp log")],
                         ["GAP", "RECOVER"])

    def test_parent_redirect_and_file_swap_are_refused(self):
        import localfiles
        folder = self.home / "other"
        folder.mkdir()
        log = folder / "language_server.log"
        log.write_text("client.go:93] Clearcut responded with HTTP code: 202 CANARY\n")
        redirected = self.home / "Library/Logs/Antigravity"
        redirected.parent.mkdir(parents=True)
        redirected.symlink_to(folder)
        self.reader.logs()
        self.assertFalse(any(a[1] == "Antigravity" for a in self.events))
        before = localfiles.metadata(self.home, log)
        log.rename(log.with_suffix(".old"))
        log.touch()
        with self.assertRaises(OSError):
            localfiles.reader(self.home, log, before)

    def test_late_history_rotation_recovery_and_second_outage(self):
        log = self.home / ".cache/amp/logs/cli.log"
        log.parent.mkdir(parents=True)
        record = '{"message":"Failed to send telemetry"}\n'
        self.reader.logs()
        self.reader.logs()
        log.write_text(record)
        self.reader.logs()
        with log.open("a") as f:
            f.write(record)
        log.rename(log.with_suffix(".old"))
        log.touch()
        self.reader.logs()
        log.unlink()
        self.reader.logs()
        self.assertEqual([a[0] for a in self.events if a[1] == "Amp"], ["HISTORY", "LOG"])
        self.assertEqual([a[0] for a in self.events if a[2].startswith("Amp log")
                          and "rotated" not in a[2]], ["GAP", "RECOVER", "GAP"])

    def test_corrupt_table_then_good_and_repeated_trace(self):
        folder = self.reader.claude / "Local Storage/leveldb"
        folder.mkdir(parents=True)
        key = b"cai_glistening_summit.last"
        (folder / "0.ldb").write_bytes(b"bad")
        (folder / "1.ldb").write_bytes(level_table(key))
        log = folder / "2.log"
        log.write_bytes(key)
        self.reader.summit()
        log.write_bytes(key * 2)
        self.reader.summit()
        self.reader.summit()
        self.assertEqual([a[0] for a in self.events if a[1] == "Claude"],
                         ["HISTORY", "HISTORY", "MARKER"])
        self.assertEqual(sum(a[0] == "GAP" for a in self.events), 1)

    def test_worker_marker_update(self):
        self.reader.claude.mkdir(parents=True)
        marker = self.reader.claude / "umber-finch.json"
        marker.touch()
        self.reader.worker_markers()
        marker.write_text("private")
        self.reader.worker_markers()
        self.reader.worker_markers()
        self.assertEqual([a[0] for a in self.events], ["HISTORY", "MARKER"])
        self.assertNotIn("private", str(self.events))

    def database(self):
        path = self.home / ".codex/logs_2.sqlite"
        path.parent.mkdir(exist_ok=True)
        db = sqlite3.connect(path)
        self.addCleanup(db.close)
        db.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, ts, target, level, feedback_log_body)")
        return path, db

    def insert(self, db):
        db.execute("INSERT INTO logs(ts,target,level,feedback_log_body) VALUES(1,?,'DEBUG',?)",
                   ("statsig_client::adapters::event_logging::http_event_logging_adapter",
                    "received Statsig event logging response status=202 SECRET"))

    def test_statsig_bounds_use_only_timestamped_matching_records(self):
        path, db = self.database()
        for stamp in (15, 3, "CANARY", None, 2**62):
            self.insert(db)
            db.execute("UPDATE logs SET ts=? WHERE id=last_insert_rowid()", (stamp,))
        db.execute("INSERT INTO logs(ts,target,level,feedback_log_body) VALUES(900,'transcript','DEBUG','SECRET')")
        db.commit()
        captured = []
        self.reader.send = lambda *a, **kw: captured.append((a, kw))
        self.reader.statsig()
        self.reader.statsig()
        (args, event), = captured
        self.assertEqual((event["entries"], event["undated"]), (5, 3))
        self.assertEqual(event["earliest_record"], "1970-01-01T00:00:03Z")
        self.assertEqual(event["latest_record"], "1970-01-01T00:00:15Z")
        self.assertNotRegex(str(captured), "SECRET|CANARY")

    def test_database_schema_and_path_drift_are_not_evidence(self):
        path, db = self.database()
        self.insert(db)
        db.commit()
        db.execute("ALTER TABLE logs RENAME TO CANARY")
        db.execute("CREATE VIEW logs AS SELECT * FROM CANARY")
        db.commit()
        self.reader.statsig()
        self.assertEqual([a[0] for a in self.events], ["GAP"])
        db.close()
        moved = path.with_suffix(".old")
        path.rename(moved)
        path.symlink_to(moved)
        self.reader.statsig()
        self.assertEqual([a[0] for a in self.events], ["GAP"])
        self.assertNotIn("CANARY", str(self.events))

    def test_replaced_locked_and_truncated_database(self):
        path, db = self.database()
        db.execute("BEGIN EXCLUSIVE")
        self.reader.statsig()
        self.insert(db)
        db.commit()
        self.reader.statsig()
        db.execute("DELETE FROM logs")
        db.commit()
        self.reader.statsig()
        path.rename(path.with_suffix(".old"))
        _, other = self.database()
        self.insert(other)
        other.commit()
        self.reader.statsig()
        self.assertEqual([a[0] for a in self.events], ["GAP", "RECOVER", "HISTORY", "HISTORY"])

    @unittest.skipUnless(sys.platform == "darwin", "requires the macOS write-denial profile")
    def test_worker_recovers_after_exit_and_closes_on_shutdown(self):
        path, db = self.database()
        db.execute("PRAGMA journal_mode=WAL")
        self.insert(db)
        db.commit()
        self.reader.statsig()
        proc = self.reader.db_worker.proc
        proc.terminate()
        proc.wait(timeout=3)
        self.insert(db)
        db.commit()
        self.reader.statsig()
        self.assertEqual([item[0] for item in self.events], ["HISTORY", "LOG"])
        new = self.reader.db_worker.proc
        self.assertIsNot(proc, new)
        self.reader.close()
        self.assertIsNotNone(new.poll())
        self.assertTrue(new.stdout.closed)
        self.assertTrue(new.stdin.closed)
        self.reader.close()

    @unittest.skipUnless(sys.platform == "darwin", "requires the macOS write-denial profile")
    def test_committed_wal_before_checkpoint_no_mutation(self):
        path, db = self.database()
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        self.insert(db)
        self.reader.statsig()
        self.assertFalse(self.events)
        db.commit()
        def snapshot():
            return {f.name: (f.stat().st_mtime_ns, f.read_bytes()) for f in path.parent.iterdir()}
        before = snapshot()
        self.reader.statsig()
        child = self.reader.db_worker.proc
        self.reader.statsig()
        self.assertIs(child, self.reader.db_worker.proc)
        self.assertEqual(before, snapshot())
        self.assertEqual([a[0] for a in self.events], ["LOG"])
        self.assertNotIn("SECRET", str(self.events))
        db.close()
        before = snapshot()
        self.reader.statsig()
        self.assertEqual(before, snapshot())
        self.assertEqual(self.events[-1][0], "GAP")
