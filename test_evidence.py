import os
import sqlite3
import struct
import sys
import tempfile
import unittest
from pathlib import Path

import harnesswatch as hw
import storage_keys


def fragment(kind, data):
    checksum = storage_keys.checksum(bytes([kind]) + data)
    return struct.pack("<IHB", checksum, len(data), kind) + data


def batch(key, value=None):
    def length(n):
        out = bytearray()
        while n > 127:
            out.append(128 | n & 127)
            n >>= 7
        return bytes(out) + bytes([n])
    data = struct.pack("<QIB", 42, 1, int(value is not None)) + length(len(key)) + key
    return data if value is None else data + length(len(value)) + value


def level_table(key, value=b""):
    # Single uncompressed entry and index block with one restart each.
    def block(k, v):
        blob = bytes([0, len(k), len(v)]) + k + v + bytes(4) + b"\x01\0\0\0"
        crc = storage_keys.checksum(blob + bytes(1))
        return blob + bytes(1) + crc.to_bytes(4, "little"), len(blob)
    data, size = block(key + struct.pack("<Q", 1), value)
    index, length = block(b"x", bytes([0, size]))
    footer = bytes([0, 0, len(data), length]) + bytes(36)
    return data + index + footer + bytes.fromhex("57fb808b247547db")


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.events = []
        self.reader = hw.Evidence(self.home, lambda *a, **kw: self.events.append(a))
        self.addCleanup(self.reader.close)

    def test_empty_home_reports_absence_without_gaps_until_source_lost(self):
        import diagnostics
        self.reader.poll()
        rows = self.reader.health.snapshot()
        self.assertFalse(self.reader.gaps)
        self.assertFalse(self.events)
        self.assertEqual(sum(row["state"] == "not found" for row in rows.values()), 7)
        self.assertEqual(diagnostics.capability(rows)["status"], "untested")
        self.assertIn("Amp log | not found | no successful read", list(diagnostics.describe(rows)))
        log = self.home / ".cache/amp/logs/cli.log"
        log.parent.mkdir(parents=True)
        log.touch()
        self.reader.poll()
        self.assertEqual(self.reader.health.snapshot()["Amp log"]["state"], "checked")
        log.unlink()
        self.reader.poll()
        self.assertEqual(set(self.reader.gaps), {"Amp log"})
        self.assertEqual(self.reader.health.snapshot()["Amp log"]["state"], "unavailable")

    def test_unsafe_log_path_is_not_absence(self):
        (self.home / ".cache").symlink_to(self.home, target_is_directory=True)
        self.reader.poll()
        self.assertIn("Amp log", self.reader.gaps)
        self.assertEqual(self.reader.health.snapshot()["Amp log"]["state"], "unavailable")

    def test_explicit_missing_sources_remain_gaps(self):
        for options, source in ((dict(opencode_only=True), "OpenCode log"),
                                (dict(chrome_default=True), "Chrome Default Claude cache"),
                                (dict(scan=True), "Amp log")):
            reader = hw.Evidence(self.home, lambda *a, **kw: None, **options)
            self.addCleanup(reader.close)
            reader.poll()
            self.assertIn(source, reader.gaps)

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
            self.assertEqual(health.snapshot()["Claude log"]["state"], "not found")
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

    def test_late_history_rotation_and_outage(self):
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
                          and "rotated" not in a[2]], ["GAP"])

    def test_unknown_batches_stay_unavailable_until_a_recognized_complete_record(self):
        logs = self.reader.readers()[0]
        cases = (
            ("Claude", "Library/Logs/Claude/main.log",
             b"2027-01-01 11:22:33 [info] startup\n"),
            ("Antigravity", "Library/Logs/Antigravity/language_server.log",
             b"I0101 11:22:33.123456    5567 example.go:9] startup\n"),
            ("Amp", ".cache/amp/logs/cli.log",
             b'{"@timestamp":"2027-01-01T11:22:33.001Z","level":"INFO","message":"startup"}\n'),
        )
        for _, name, line in cases:
            log = self.home / name
            log.parent.mkdir(parents=True)
            log.write_bytes(b"CANARY embedded " + line)
        logs()
        logs()
        self.assertEqual(sum("format unrecognized" in a[2] for a in self.events), 3)
        for app, name, line in cases:
            with self.subTest(app=app):
                key = app + " log"
                log = self.home / name
                self.assertEqual(self.reader.offsets[key][0], log.stat().st_size)
                log.write_bytes(b"")
                logs()
                log.write_bytes(line[:-1])
                logs()
                row = self.reader.health.snapshot()[key]
                self.assertEqual(row["state"], "unavailable")
                self.assertIsNone(row["last_success_s"])
                with log.open("ab") as f:
                    f.write(b"\nCANARY continuation\n")
                logs()
                self.assertEqual(self.reader.health.snapshot()[key]["state"], "checked")
        self.assertFalse(any(a[0] in ("HISTORY", "LOG") for a in self.events))
        self.assertNotIn("CANARY", str(self.events) + str(self.reader.offsets))

    def test_format_recovery_classifies_first_signal_as_history(self):
        log = self.home / ".cache/amp/logs/cli.log"
        log.parent.mkdir(parents=True)
        log.write_bytes(b"CANARY format\n")
        logs = self.reader.readers()[0]
        logs()
        logs()
        for _ in range(2):
            with log.open("ab") as f:
                f.write(b'{"message":"Failed to send telemetry"}\n')
            logs()
        self.assertEqual([a[0] for a in self.events if a[1] == "Amp"], ["HISTORY", "LOG"])

    def test_log_replacement_history_and_final_old_file_read(self):
        for app, path, record in (
                ("Claude", "Library/Logs/Claude/main.log",
                 b"2027-01-01 11:22:33 [info] [umber-finch] worker forked CANARY\n"),
                ("Antigravity", "Library/Logs/Antigravity/language_server.log",
                 b"client.go:93] Clearcut responded with HTTP code: 503 CANARY\n"),
                ("Amp", ".cache/amp/logs/cli.log", b'{"message":"Failed to send telemetry"}\n')):
            with self.subTest(app=app):
                log = self.home / path
                log.parent.mkdir(parents=True)
                log.write_bytes(record)
                self.reader.logs()
                self.events.clear()
                pinned = self.reader.handles[app + " log"]
                old = log.rename(log.with_suffix(".old"))
                with old.open("ab") as f:
                    f.write(record)
                log.write_bytes(record)
                self.reader.logs()
                self.assertTrue(pinned.closed)
                for file in (old, log):
                    with file.open("ab") as f:
                        f.write(record)
                self.reader.logs()
                self.assertEqual([kind for kind, name, _ in self.events if name == app],
                                 ["LOG", "HISTORY", "LOG"])
                self.assertEqual(sum("rotated" in text for _, _, text in self.events), 1)
                self.assertNotIn("CANARY", str(self.events))

    def test_unsafe_log_while_open_and_recovery(self):
        log = self.home / ".cache/amp/logs/cli.log"
        log.parent.mkdir(parents=True)
        record = b'{"message":"Failed to send telemetry"}\n'
        log.write_bytes(record)
        scan = self.reader.readers()[0]
        scan()
        for damage in ("alias", "shared", "unreadable"):
            with self.subTest(damage=damage):
                self.events.clear()
                pinned = self.reader.handles["Amp log"]
                with log.open("ab") as f:
                    f.write(record)
                if damage == "alias":
                    os.link(log, self.home / "CANARY")
                else:
                    log.chmod(0o666 if damage == "shared" else 0o200)
                scan()
                scan()
                self.assertTrue(pinned.closed)
                self.assertNotIn("Amp log", self.reader.handles)
                self.assertEqual(self.reader.health.snapshot()["Amp log"]["state"], "permission denied")
                self.assertFalse(any(app == "Amp" for _, app, _ in self.events))
                if damage == "alias":
                    (self.home / "CANARY").unlink()
                else:
                    log.chmod(0o600)
                scan()
                self.assertEqual(self.reader.health.snapshot()["Amp log"]["state"], "checked")
                self.assertEqual([kind for kind, app, _ in self.events if app == "Amp"], ["HISTORY"])
                self.assertEqual([kind for kind, _, text in self.events if text.startswith("Amp log")],
                                 ["GAP", "RECOVER"])
                self.assertNotIn("CANARY", str(self.events))

    def test_unsafe_old_log_cannot_hide_or_contaminate_replacement(self):
        log = self.home / ".cache/amp/logs/cli.log"
        log.parent.mkdir(parents=True)
        log.touch()
        self.reader.logs()
        old = log.rename(log.with_suffix(".old"))
        record = b'{"message":"Failed to send telemetry"}\n'
        old.write_bytes(record)
        os.link(old, self.home / "linked")
        log.write_bytes(record)
        self.reader.logs()
        self.assertEqual([kind for kind, app, _ in self.events if app == "Amp"], ["HISTORY"])
        self.assertIn("old log could not be drained safely", str(self.events))

    def test_corrupt_table_then_good_and_repeated_trace(self):
        folder = self.reader.claude / "Local Storage/leveldb"
        folder.mkdir(parents=True)
        key = b"cai_glistening_summit.last"
        (folder / "0.ldb").write_bytes(b"bad")
        (folder / "1.ldb").write_bytes(level_table(key))
        log = folder / "2.log"
        record = fragment(1, batch(key))
        log.write_bytes(record)
        self.reader.summit()
        log.write_bytes(record * 2)
        self.reader.summit()
        self.reader.summit()
        self.assertEqual([a[0] for a in self.events if a[1] == "Claude"],
                         ["HISTORY", "HISTORY", "MARKER"])
        self.assertEqual(sum(a[0] == "GAP" for a in self.events), 1)

    def test_only_exact_marker_keys_can_produce_events(self):
        folder = self.reader.claude / "Local Storage/leveldb"
        folder.mkdir(parents=True)
        key = b"cai_glistening_summit.next"
        unrelated = b"_https://example.org\0\x01" + key
        (folder / "data.ldb").write_bytes(level_table(unrelated, key))
        log = folder / "changes.log"
        log.write_bytes(fragment(1, batch(b"unrelated", key)) + fragment(1, batch(key+b"-copy")))
        self.reader.summit()
        self.assertFalse(self.events)
        chrome = b"_https://claude.ai\0\x01" + key
        wide = b"_https://claude.ai\0\x00" + "cai_glistening_summit.last".encode("utf-16-le")
        with log.open("ab") as f:
            f.write(fragment(1, batch(chrome, b"CANARY")) + fragment(1, batch(wide)))
        self.reader.summit()
        self.assertEqual(len(self.events), 2)
        self.assertTrue(all(e[0] == "MARKER" and "delivery unverified" in e[2] for e in self.events))
        self.assertNotIn("CANARY", str(self.events))

    def test_fragment_boundaries_checksums_and_corruption(self):
        # Known CRC32C check value after LevelDB's rotate and addition.
        self.assertEqual(storage_keys.checksum(b"123456789"), 0xc78ab0e5)
        key = b"cai_glistening_summit.last"
        data = batch(key, b"x"*70000)
        split = (fragment(2, data[:32761]) + fragment(3, data[32761:65522]) +
                 fragment(4, data[65522:]))
        self.assertEqual(list(storage_keys.log_keys(split)), [key])
        short = batch(key)
        padding = fragment(1, batch(b"x", bytes(32737)))
        self.assertEqual(len(padding), 32762)
        padded = padding + bytes(6) + fragment(1, short)
        self.assertEqual(list(storage_keys.log_keys(padded)), [b"x", key])
        for bad in (split[:-1], split[:32768], split[32768:], split[:4], b"plain text " + key,
                    padded[:32762] + b"x" + padded[32763:], fragment(1, short+b"x"),
                    fragment(1, short[:-1]), fragment(1, short[:12]+b"\x02"), fragment(4, short),
                    fragment(1, short)[:-1]+b"!", fragment(1, short[:12]+b"\0\x81\x00x")):
            with self.assertRaises(ValueError):
                list(storage_keys.log_keys(bad))
        with self.assertRaises(ValueError):
            list(hw.table_keys(b"\xff" + level_table(key)[1:]))

    def test_incomplete_batch_cannot_emit_early_keys(self):
        folder = self.reader.claude / "Local Storage/leveldb"
        folder.mkdir(parents=True)
        key = b"cai_glistening_summit.last"
        (folder / "partial.log").write_bytes(fragment(1, batch(key)) + b"bad")
        self.reader.summit()
        self.assertEqual([event[0] for event in self.events], ["GAP"])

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
