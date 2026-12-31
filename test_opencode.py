"""One fixed OpenCode log, no app launch or network access."""
import contextlib
import ctypes as c
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import diagnostics
import harnesswatch as hw
import localfiles
import logsignals
import reports
import windowsfiles


LINE = (b'timestamp=2026-01-01T00:00:00.123Z level=INFO run=abcdef12 '
        b'message="llm runtime selected" llm.runtime=ai-sdk llm.provider=opencode '
        b'llm.model=CANARY\r\n')


class LogTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.log = self.root / ".local/share/opencode/log/opencode.log"
        self.log.parent.mkdir(parents=True)
        self.log.write_bytes(LINE)
        self.log.chmod(0o600)
        self.seen = []
        self.reader = hw.Evidence(self.root, self.capture, opencode_only=True)
        self.addCleanup(self.reader.close)

    def capture(self, kind, app, detail, **fields):
        self.seen.append((kind, app, detail, fields))

    def state(self):
        checks = self.reader.health.snapshot()
        self.assertEqual(set(checks), {"OpenCode log"})
        return checks["OpenCode log"]["state"]

    def test_unquoted_upgrade_is_a_local_installer_result(self):
        prefix = LINE.split(b"message=")[0]
        record = prefix + b'message=upgraded method=curl target=99.98.97 stdout="CANARY" stderr=""\r\n'
        self.log.write_bytes(record + record[:-1])
        self.reader.poll()
        with self.log.open("ab") as f:
            f.write(b"\n")
        self.reader.poll()
        self.reader.poll()
        rows = [row for row in self.seen if row[1] == "OpenCode"]
        self.assertEqual([(kind, fields["signal"], fields["entries"]) for kind, _, _, fields in rows],
                         [("HISTORY", "upgrade-reported", 1), ("LOG", "upgrade-reported", 1)])
        for _, _, text, fields in rows:
            self.assertIn("download source unknown", text)
            self.assertEqual(fields["earliest_record"], "2026-01-01T00:00:00.123Z")
        for private in ("CANARY", "99.98.97", "curl", "abcdef12"):
            self.assertNotIn(private, str(self.seen))

    def test_upgrade_lookalikes_do_not_trigger(self):
        record = LINE.split(b"message=")[0] + b'message=upgraded method=brew target=1.2.3 stdout="" stderr=""\n'
        lines = [record.replace(a, b) for a, b in (
            (b"INFO", b"WARN"), (b"abcdef12", b"x"), (b"brew", b"unknown"),
            (b"upgraded", b"upgraded-other"), (b"1.2.3", b"1.2.3-suffix"),
            (b"stdout=", b"output="), (b"message=", b"message=other message="))]
        lines += [b"transcript " + record, record.replace(b"2026-01-", b"2026-99-")]
        data = b"".join(lines)
        self.assertEqual(logsignals.signals("OpenCode", data, 0, len(data)), ({}, 1))

    def test_reopen_partial_rotation_and_recovery(self):
        self.reader.poll()
        self.assertEqual(self.state(), "checked")
        self.assertEqual(diagnostics.capability(self.reader.health.snapshot())["status"], "untested")
        with self.log.open("ab") as f:
            f.write(LINE[:-1])
        self.reader.poll()
        with self.log.open("ab") as f:
            f.write(b"\n")
        self.reader.poll()
        self.reader.poll()
        self.log.rename(self.root / "older")
        self.reader.poll()
        self.assertEqual(self.state(), "unavailable")
        self.log.write_bytes(b"unknown CANARY format\n")
        self.log.chmod(0o600)
        self.reader.poll()
        self.assertEqual(self.state(), "unavailable")
        self.log.write_bytes(LINE)
        self.reader.poll()
        self.assertEqual(self.state(), "checked")
        self.assertEqual([kind for kind, app, _, _ in self.seen if app == "OpenCode"],
                         ["HISTORY", "LOG", "HISTORY"])
        self.assertTrue(any("rotated" in detail for _, _, detail, _ in self.seen))
        self.assertNotIn("CANARY", str(self.seen) + str(self.reader.offsets))

    @unittest.skipIf(os.name == "nt", "macOS default log set")
    def test_default_mac_watch_rechecks_permissions_format_and_rotation(self):
        reader = hw.Evidence(self.root, self.capture)
        self.addCleanup(reader.close)
        poll = reader.readers()[0]

        def check(state):
            poll()
            self.assertEqual(reader.health.snapshot()["OpenCode log"]["state"], state)

        check("checked")
        self.log.chmod(0o666)
        with self.log.open("ab") as handle:
            handle.write(LINE)
        check("permission denied")
        self.log.chmod(0o600)
        check("checked")
        with self.log.open("ab") as handle:
            handle.write(b"malformed CANARY record\n")
        check("unavailable")
        self.log.rename(self.root / "old")
        self.log.write_bytes(LINE)
        self.log.chmod(0o600)
        check("checked")
        with self.log.open("ab") as handle:
            handle.write(LINE)
        check("checked")
        self.assertEqual([k for k, app, _, _ in self.seen if app == "OpenCode"],
                         ["HISTORY", "HISTORY", "HISTORY", "LOG"])
        self.assertTrue(any("rotated" in detail for _, _, detail, _ in self.seen))
        self.assertNotIn("CANARY", str(self.seen))

    def test_drain_share_once_and_keep_replacement_historical(self):
        self.reader.poll()
        pinned = self.reader.handles["OpenCode log"]
        old = self.log.rename(self.root / "older")
        with old.open("ab") as f:
            f.write(b'timestamp=2026-01-01T00:00:00.123Z level=INFO run=abcdef12 '
                    b'message="full sync" sessionID=ses_000000123456CANARY12345678\n')
        self.log.write_bytes(LINE)
        self.log.chmod(0o600)
        self.reader.poll()
        self.assertTrue(pinned.closed)
        with old.open("ab") as f:
            f.write(LINE)
        self.reader.poll()
        self.assertEqual([(k, fields["signal"]) for k, app, _, fields in self.seen if app == "OpenCode"],
                         [("HISTORY", "runtime-opencode-prefix"), ("LOG", "share-sync"),
                          ("HISTORY", "runtime-opencode-prefix")])
        self.assertIn("later old-file writes", str(self.seen))
        self.assertNotIn("CANARY", str(self.seen))
        latest = self.reader.handles["OpenCode log"]
        self.reader.close()
        self.assertTrue(latest.closed)

    @unittest.skipIf(os.name == "nt", "POSIX log permissions")
    def test_refuse_unsafe_rotated_handle_without_losing_replacement(self):
        for damage in ("shared", "unreadable", "alias", "format"):
            with self.subTest(damage=damage):
                self.reader.poll()
                self.seen.clear()
                old = self.log.rename(self.root / damage)
                with old.open("ab") as f:
                    f.write(b"CANARY\n" if damage == "format" else LINE)
                if damage == "alias":
                    os.link(old, self.root / "second")
                elif damage != "format":
                    old.chmod(0o666 if damage == "shared" else 0o200)
                self.log.write_bytes(LINE)
                self.log.chmod(0o600)
                self.reader.poll()
                self.assertEqual(self.state(), "checked")
                self.assertIn("could not be drained safely", str(self.seen))
                self.assertEqual([k for k, app, _, _ in self.seen if app == "OpenCode"], ["HISTORY"])
                self.assertNotIn("CANARY", str(self.seen))

    def test_denied_reopen_releases_old_log_without_draining(self):
        self.reader.poll()
        pinned = self.reader.handles["OpenCode log"]
        with self.log.open("ab") as f:
            f.write(LINE)
        with patch("localfiles.opencode_log", side_effect=PermissionError):
            self.reader.poll()
        self.assertTrue(pinned.closed)
        self.assertEqual(self.state(), "permission denied")
        self.reader.poll()
        self.assertEqual([k for k, app, _, _ in self.seen if app == "OpenCode"], ["HISTORY", "HISTORY"])

    def test_drift_does_not_certify_a_read(self):
        self.log.write_bytes(b'embedded ' + LINE)
        self.reader.poll()
        self.assertEqual(self.state(), "unavailable")
        self.assertIn("format unrecognized", str(self.seen))
        self.assertNotIn("CANARY", str(self.seen))

    def test_crlf_and_windows_seek_without_pread(self):
        with self.log.open("rb", buffering=0) as f, patch.object(logsignals, "os", spec=["fstat"]) as fs:
            fs.fstat = os.fstat
            cursor, found, *_ = logsignals.read(f, "OpenCode", None, b"test", check_format=True)
            self.assertEqual(found, {"runtime-opencode-prefix": 1})
            self.assertFalse(logsignals.read(f, "OpenCode", cursor, b"test")[1])

    @unittest.skipIf(os.name == "nt", "POSIX file types")
    def test_refuse_links_shared_file_and_fifo(self):
        self.log.chmod(0o666)
        with self.assertRaises(PermissionError):
            localfiles.opencode_log(self.root)
        self.log.chmod(0o600)
        other = self.root / "copy"
        os.link(self.log, other)
        with self.assertRaises(PermissionError):
            localfiles.opencode_log(self.root)
        self.log.unlink()
        self.log.symlink_to(other)
        with self.assertRaises(OSError):
            localfiles.opencode_log(self.root)
        self.log.unlink()
        os.mkfifo(self.log)
        with self.assertRaises(OSError):
            localfiles.opencode_log(self.root)
        self.log.unlink()
        self.log.parent.rename(self.root / "rotated")
        self.log.parent.symlink_to(self.root / "rotated")
        with self.assertRaises(OSError):
            localfiles.opencode_log(self.root)

    def test_no_implicit_checks_or_incompatible_options(self):
        import portable
        for platform in ("linux", "win32"):
            with patch.object(sys, "platform", platform), patch("localfiles.opencode_log") as read, \
                    patch.object(portable, "watch"), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()):
                for arg in ("--network-only", "--fields", "--reveal-titles", "--chrome-default",
                            "--capabilities", "--prepare"):
                    with patch.object(sys, "argv", ["hw", "--opencode-log", arg]), self.assertRaises(SystemExit):
                        hw.main()
                with patch.object(sys, "argv", ["hw", "--seconds", "1"]):
                    self.assertEqual(hw.main(), 0)
                read.assert_not_called()

    def test_selected_scan_checks_one_file_and_reviews_redacted(self):
        args = ["hw", "--opencode-log", "--scan", "--save", str(self.root / "audit")]
        with patch.object(Path, "home", return_value=self.root), patch.object(sys, "argv", args), \
                patch.object(hw.Evidence, "statsig", side_effect=AssertionError), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(hw.main(), 0)
            reports.review(self.root / "audit")
        self.assertIn("Local checks 1/1", out.getvalue())
        self.assertIn("send unverified", out.getvalue())
        self.assertNotIn("CANARY", out.getvalue() + (self.root / "audit").read_text())

    def test_unavailable_scan_reports_failure_and_preserves_review(self):
        args = ["hw", "--opencode-log", "--scan", "--save", str(self.root / "denied")]
        with patch.object(sys, "argv", args), patch.object(localfiles, "opencode_log",
                side_effect=PermissionError("CANARY")), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(hw.main(), 1)
            reports.review(self.root / "denied")
        self.assertIn("permission denied", out.getvalue())
        self.assertNotIn("CANARY", out.getvalue() + (self.root / "denied").read_text())

    def test_windows_audit_recovery_never_starts_duplicate_log_reader(self):
        import windowsaudit
        stream = iter([dict(kind="ready", failure=True), dict(kind="interval", reason="clock gap"),
                       dict(kind="ready", failure=True)])
        monitor = hw.Monitor(self.capture)
        reader = monitor.portable_readers = hw.engine.Readers(self.reader, self.capture)
        self.addCleanup(reader.close)
        with patch.object(windowsaudit, "feed", return_value=stream), \
                patch.object(reader, "start", wraps=reader.start) as start:
            windowsaudit.watch(monitor, 0)
        start.assert_called_once()
        self.assertIn("diagnostic_reads", self.seen[-1][3])
        self.assertTrue(reader.stop.is_set())

    def test_reader_deadline_and_final_health(self):
        monitor = hw.Monitor(self.capture)
        readers = monitor.portable_readers = hw.engine.Readers(self.reader, self.capture)
        self.addCleanup(readers.close)
        monitor.portable_status("start", coverage=hw.engine.capabilities("sampled", ready=True))
        monitor.portable_status("stop", active=0, coverage=hw.engine.capabilities("sampled", ready=True))
        self.assertIn("diagnostic_reads", self.seen[-1][3])
        self.assertTrue(readers.stop.is_set())
        readers.completed["logs"] = time.monotonic() - 16, time.monotonic()
        monitor.portable_tick()
        monitor.portable_tick()
        readers.completed["logs"] = time.monotonic(), time.monotonic()
        monitor.portable_tick()
        self.assertEqual([x[0] for x in self.seen[-2:]], ["GAP", "RECOVER"])

    def test_windows_owner_file_index_and_links(self):
        api = Mock()
        api.sid = api.sid_string.return_value = "same"
        def security(handle, kind, info, sid, group, acl, audit, descriptor):
            self.assertEqual((kind, info), (1, 1))
            c.cast(sid, c.POINTER(c.c_void_p))[0] = 123
            c.cast(descriptor, c.POINTER(c.c_void_p))[0] = 456
            return 0
        def inspect(handle, info):
            record = c.cast(info, c.POINTER(windowsfiles.FileInfo)).contents
            record.links, record.attributes, record.low = links, flags, index
            record.high, record.volume = 0, 5
            return 1
        api.security.GetSecurityInfo.side_effect = security
        api.kernel.GetFileInformationByHandle.side_effect = inspect
        self.assertEqual(c.sizeof(windowsfiles.FileInfo), 52)
        links, flags, index = 1, 0, 7
        self.assertEqual(windowsfiles.log_identity(api, 1), (5, 0, 7))
        for links, flags, index in ((1, 0, 0), (2, 0, 7), (1, 0x400, 7), (1, 0x1000, 7)):
            with self.assertRaises(OSError):
                windowsfiles.log_identity(api, 1)
        api.sid_string.return_value = "different"
        with self.assertRaises(PermissionError):
            windowsfiles.log_identity(api, 1)
        self.assertEqual(api.free.call_count, 6)
