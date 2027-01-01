import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

import harnesswatch as hw


def pixel(host=b"s-cdn.anthropic.com", status=b"200", extra=b""):
    key = (b"1/0/https://" + host + b"/images/12.gif?bk=SECRET&v=122&ui=PRIVATE"
           b"&u=https%3A%2F%2Fclaude.ai%2Fnew&cf=CANARY" + extra)
    meta = b"HTTP/1.1 " + status + b"\0Sift Science, Inc."
    return (hw.CACHE_MAGIC + bytes(4) + len(key).to_bytes(4, "little") + bytes(8)
            + key + b"GIF89a\x01\x00\x01\x00" + meta + bytes(32)
            + bytes.fromhex("d8410d97456ffaf4") + bytes(8)
            + len(meta).to_bytes(4, "little") + bytes(4))


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.events = []
        self.emit = lambda *a, **kw: self.events.append((a, kw))
        self.evidence = hw.Evidence(self.home, self.emit)
        self.addCleanup(self.evidence.close)

    def test_name_and_bundle_matching(self):
        examples = {
            "/Applications/ChatGPT.app/Contents/Frameworks/Codex (Aperitif)": "Codex",
            "/Users/example/.amp/bin/amp": "Amp",
            "/tmp/Codex Computer Use.app/Contents/MacOS/SkyComputerUseService": "Codex",
            "/tmp/Codex Computer Use.app.old/Contents/MacOS/SkyComputerUseService": None,
            "/tmp/Not Codex Computer Use.app/Contents/MacOS/SkyComputerUseService": None,
            "/tmp/SkyComputerUseService": None,
            "/Applications/Antigravity.app/Contents/Resources/bin/language_server": "Antigravity",
            "/Applications/Claude.app/Contents/MacOS/Claude": "Claude",
            "/usr/local/bin/language_server": None,
            "/tmp/.gemini/antigravity/language_server": "Antigravity",
            "/tmp/.gemini/antigravity/bin/language_server": "Antigravity",
            "/tmp/.gemini/antigravity-notes/bin/language_server": None,
            "/tmp/.gemini/antigravity/scratch/project/language_server": None,
            "/tmp/.gemini/antigravity/bin/language_server_old": None,
            "/opt/amphetamine": None,
            "/opt/claude-demo": None,
        }
        for path, expected in examples.items():
            self.assertEqual(hw.classify(path), expected)

    def test_cursor_bundle_requires_the_specific_desktop_or_matching_helper(self):
        base = "/Applications/Cursor.app/Contents/"
        for name in ("Cursor", "Electron"):
            self.assertEqual(hw.classify(base + "MacOS/" + name), "Cursor")
            self.assertIsNone(hw.classify("/Applications/NotCursor.app/Contents/MacOS/" + name))
        for suffix in ("", " (Renderer)", " (GPU)", " (Plugin)"):
            name = "Cursor Helper" + suffix
            folder = base + f"Frameworks/{name}.app/Contents/MacOS/"
            self.assertEqual(hw.classify(folder + name), "Cursor")
            self.assertEqual(hw.classify(name, replay=True), "Cursor")
            self.assertIsNone(hw.classify("/tmp/" + name))
            self.assertIsNone(hw.classify(folder + name + "Notes"))
        for relative in ("MacOS/Updater", "Resources/node", "Resources/Electron", "MacOS/Cursor Helper",
                         "Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper (GPU)"):
            self.assertIsNone(hw.classify(base + relative))
        self.assertIsNone(hw.classify(base + "MacOS/Electron", replay=True))

    def test_ipv6_and_private_peers(self):
        self.assertEqual(hw.remote("2606:4700:4700::1111.443"), ("2606:4700:4700::1111", 443))
        self.assertEqual(hw.remote("[2606:4700:4700::1111]:443")[1], 443)
        for addr in ["127.0.0.1:443", "[::1]:123", "192.168.1.1:1", "224.0.0.1:443",
                     "[::ffff:127.0.0.1]:443", "fe80::1%en0.443"]:
            self.assertIsNone(hw.remote(addr))

    def test_first_counter_and_counter_reset(self):
        m = hw.Monitor(self.emit, {("Claude", "34.54.194.141", 443)})
        sample = (",bytes_out,state,bytes_in,\n"
                  "Claude Helper.22,0,,0,\n"
                  "tcp4 10.0.0.2:7<->34.54.194.141:443,{},Established,22,\n"
                  "udp4 10.0.0.2:9<->8.8.8.8:443,2,,22,\n"
                  "tcp4 127.0.0.1:1<->127.0.0.1:2,50,,20,\n"
                  "NotClaude.67,0,,0,\n"
                  "tcp4 10.0.0.2:8<->1.1.1.1:443,90,,10,\n")
        hw.parse_nettop(io.StringIO("".join(sample.format(i) for i in (9, 9, 11, 1))),
                        m, lambda: {22: "Claude"})
        self.assertEqual(m.observations, 8)
        self.assertEqual(m.initial["Claude"], 12)
        self.assertEqual(m.traffic["Claude"], 2)
        self.assertEqual([args[0] for args, _ in self.events], ["KNOWN", "NEW"])

    def test_header_only_is_a_failure(self):
        with self.assertRaises(ValueError):
            hw.parse_nettop(io.StringIO(",state,bytes_in,bytes_out,\n"),
                            hw.Monitor(self.emit), lambda: {})

    def test_pixel_refuses_mentions_and_incomplete_entries(self):
        self.assertIsNone(hw.sift(io.BytesIO(pixel(b"not-s-cdn.anthropic.com"))))
        self.assertIsNone(hw.sift(io.BytesIO(b"some web page " + pixel())))
        self.assertIsNone(hw.sift(io.BytesIO(pixel()[:-10])))
        self.assertEqual(hw.sift(io.BytesIO(pixel(status=b"403")))[0], "pixel key only")

    def test_cache_reports_modification_range_for_matching_files_only(self):
        import datetime
        folder = self.evidence.claude / "Cache/Cache_Data"
        folder.mkdir(parents=True)
        for stamp in (5, 25, 40):
            entry = folder / f"entry{stamp}_0"
            entry.write_bytes(pixel() if stamp < 40 else b"unrelated")
            os.utime(entry, (stamp, stamp))
        self.evidence.pixels()
        event, = [f for a, f in self.events if a[0] == "HISTORY"]
        self.assertEqual(event["entries"], 2)
        self.assertEqual([datetime.datetime.fromisoformat(event[k]).timestamp()
                          for k in ("oldest_file", "newest_file")], [5, 25])

    def test_history_then_new_pixel_is_redacted(self):
        folder = self.evidence.claude / "Cache/Cache_Data"
        folder.mkdir(parents=True)
        (folder / "first_0").write_bytes(pixel())
        self.evidence.poll()
        self.evidence.poll()
        (folder / "next_0").write_bytes(pixel(extra=b"&rf=HIDDEN"))
        self.evidence.poll()
        events = [args for args, kw in self.events if kw.get("evidence") == "sift"]
        self.assertEqual([e[0] for e in events], ["HISTORY", "CACHE"])
        self.assertIn("HTTP 200", events[0][2])
        self.assertIn("referrer", events[1][2])
        self.assertNotRegex(str(self.events), "SECRET|CANARY|PRIVATE|HIDDEN|https://")

    @unittest.skipUnless(sys.platform == "darwin", "Darwin bulk attributes")
    def test_cache_bulk_fallback_and_replacement(self):
        from unittest.mock import patch
        import macos
        folder = self.evidence.claude / "Cache/Cache_Data"
        folder.mkdir(parents=True)
        path = folder / "entry_0"
        path.write_bytes(pixel())
        (folder / "alias_0").symlink_to(path)
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            index = macos.cache_index(fd)
            self.assertEqual(index, {"entry_0": hw.signature(path.stat())})
            with patch("macos.cache_index", side_effect=ValueError("bad layout")):
                self.assertEqual(hw.cache_index(fd), index)
        finally:
            os.close(fd)
        self.evidence.pixels()
        old = path.stat()
        replacement = folder / "replacement"
        replacement.write_bytes(pixel())
        os.utime(replacement, ns=(old.st_atime_ns, old.st_mtime_ns))
        replacement.replace(path)
        self.evidence.pixels()
        self.assertEqual([a[0] for a, kw in self.events if kw.get("signal")], ["HISTORY", "CACHE"])
        with self.assertRaises(ValueError):
            list(macos._entries(bytes(72), 1))

    def test_claude_cache_sibling_alias_does_not_allow_further_redirects(self):
        folder = self.evidence.claude / "Cache.noindex/Cache_Data"
        folder.mkdir(parents=True)
        (folder / "entry_0").write_bytes(pixel())
        alias = self.evidence.claude / "Cache"
        alias.symlink_to("Cache.noindex")
        self.evidence.pixels()
        folder.parent.rename(self.evidence.claude / "other")
        folder.parent.symlink_to("other")
        self.evidence.pixels()
        alias.unlink()
        alias.symlink_to("other")
        self.evidence.pixels()
        self.assertEqual([a[0] for a, kw in self.events], ["HISTORY", "GAP"])

    @unittest.skipUnless(sys.platform == "darwin", "Darwin bulk attributes")
    def test_unchanged_metadata_reuse_does_not_hide_in_place_writes(self):
        import macos
        from unittest.mock import patch
        folder = self.evidence.claude / "Cache/Cache_Data"
        folder.mkdir(parents=True)
        entry = folder / "entry_0"
        entry.write_bytes(pixel())
        stamp = folder.stat()
        self.evidence.pixels()
        self.assertTrue(self.evidence.cache_chunks)
        checked = self.evidence.cache
        with patch.object(macos, "_entries", wraps=macos._entries) as parse:
            self.evidence.pixels()
            self.assertEqual(parse.call_count, 0)
            self.assertIs(self.evidence.cache, checked)
            entry.write_bytes(pixel(status=b"201"))
            os.utime(entry, ns=(stamp.st_atime_ns, entry.stat().st_mtime_ns + 1000000))
            os.utime(folder, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            self.evidence.pixels()
            self.assertGreater(parse.call_count, 0)
        self.assertEqual([a[0] for a, kw in self.events], ["HISTORY", "CACHE"])
        self.assertIn("HTTP 200", self.events[0][0][2])
        self.assertIn("pixel key only", self.events[-1][0][2])
        entry.unlink()
        self.evidence.pixels()
        self.assertFalse(self.evidence.cache)

    @unittest.skipUnless(sys.platform == "darwin", "Darwin bulk attributes")
    def test_interrupted_cache_scan_does_not_commit_the_new_index(self):
        from unittest.mock import patch
        folder = self.evidence.claude / "Cache/Cache_Data"
        folder.mkdir(parents=True)
        (folder / "old_0").write_bytes(pixel())
        self.evidence.pixels()
        (folder / "new_0").write_bytes(pixel())
        with patch.object(self.evidence, "read_pixel", side_effect=RuntimeError), self.assertRaises(RuntimeError):
            self.evidence.pixels()
        self.evidence.pixels()
        self.evidence.pixels()
        self.assertEqual([a[0] for a, kw in self.events if kw.get("signal")], ["HISTORY", "CACHE"])

    @unittest.skipUnless(sys.platform == "darwin", "Darwin bulk attributes")
    def test_metadata_batch_boundaries_and_uncached_tail(self):
        import macos
        from unittest.mock import patch
        chunks = {}

        def scan(sequence, previous=None):
            values = iter(sequence)
            def bulk(fd, request, buf, size, flags):
                value = next(values, None)
                if value is None:
                    return 0
                buf[0] = value
                return 1
            with patch("macos.ctypes.CDLL") as lib, patch("macos._entries",
                    side_effect=lambda buf, count: [(buf.raw[0], count)]):
                lib.return_value.getattrlistbulk.side_effect = bulk
                return macos.cache_index(0, chunks, previous)

        index = scan(range(3))
        self.assertIs(scan(range(3), index), index)
        for sequence in (range(2), range(4), [0, 1, 7, 3], range(63), range(65),
                         [*range(64), 95], range(64), range(63), range(0)):
            index = scan(sequence, index)
            self.assertEqual(index, dict.fromkeys(sequence, 1))
            self.assertLessEqual(len(chunks), 64)

    def test_live_backlog_prioritizes_changes_and_preserves_history(self):
        import threading
        from unittest.mock import patch
        folder = self.evidence.claude / "Cache/Cache_Data"
        folder.mkdir(parents=True)
        for i in range(3):
            (folder / f"old{i}_0").write_bytes(pixel())
        self.evidence.live_stop = threading.Event()
        scan = self.evidence.readers()[-1]
        # Bound the first two passes to one entry each regardless of wall time.
        with patch.object(self.evidence.live_stop, "is_set", side_effect=[False, True]):
            self.assertFalse(scan())
        self.assertEqual(self.evidence.health.snapshot()["Claude Sift cache"]["state"], "incomplete")
        fresh = folder / "fresh_0"
        fresh.write_bytes(pixel(extra=b"&rf=SECRET"))
        os.utime(fresh, (10, 10))  # An older timestamp must not hide a new key.
        with patch.object(self.evidence.live_stop, "is_set", side_effect=[False, True]):
            self.assertFalse(scan())
        scan()
        scan()
        seen = [(a[0], f["entries"]) for a, f in self.events if "entries" in f]
        self.assertEqual(seen, [("HISTORY", 1), ("CACHE", 1), ("HISTORY", 2)])
        self.assertEqual(self.evidence.health.snapshot()["Claude Sift cache"]["state"], "checked")
        self.assertNotRegex(str(self.events), "SECRET|PRIVATE|CANARY")

    def test_unreadable_initial_cache_retry_is_not_new_activity(self):
        from unittest.mock import patch
        folder = self.evidence.claude / "Cache/Cache_Data"
        folder.mkdir(parents=True)
        (folder / "old_0").write_bytes(pixel())
        with patch.object(self.evidence, "read_pixel", side_effect=OSError("PRIVATE")):
            self.evidence.pixels()
        self.evidence.pixels()
        self.evidence.pixels()
        self.assertEqual([a[0] for a, _ in self.events], ["GAP", "RECOVER", "HISTORY"])
        self.assertNotIn("PRIVATE", str(self.events))

    def test_desktop_reads_only_the_prefix_of_an_unrelated_key(self):
        stream = io.BytesIO(pixel(b"unrelated.example", extra=b"&private=" + b"x" * 4000))
        self.assertIsNone(hw.sift(stream))
        self.assertEqual(stream.tell(), 24 + 88)
        for invalid in (b"\t", b"\r", b"\n", b"\0", b"\x7f", b" "):
            self.assertIsNone(hw.sift(io.BytesIO(pixel(extra=b"&t=hidden" + invalid))))
        self.assertEqual(hw.sift(io.BytesIO(pixel(extra=b"&t=" + b"x" * 4000)))[-1].title_state,
                         "sensitive")

    def test_cache_hard_links_are_never_read(self):
        from unittest.mock import patch
        folder = self.evidence.claude / "Cache/Cache_Data"
        folder.mkdir(parents=True)
        outside = self.home / "private"
        outside.write_bytes(pixel())
        os.link(outside, folder / "entry_0")
        with patch("harnesswatch.pixel_key", side_effect=AssertionError):
            self.evidence.pixels()
        self.assertEqual([a[0] for a, _ in self.events], ["GAP"])
        self.assertFalse(self.evidence.cache)
        outside.unlink()
        self.evidence.pixels()
        self.assertEqual([a[0] for a, _ in self.events], ["GAP", "RECOVER", "HISTORY"])

    def test_replaced_cache_entry_cannot_redirect_reads(self):
        from unittest.mock import patch
        folder = self.evidence.claude / "Cache/Cache_Data"
        folder.mkdir(parents=True)
        external = self.home / "outside"
        external.write_bytes(pixel())
        (folder / "entry_0").symlink_to(external)
        with patch("harnesswatch.cache_index", return_value={"entry_0": hw.signature(external.stat())}):
            self.evidence.pixels()
        self.assertEqual([a[0] for a, kw in self.events], ["GAP"])
        self.assertFalse(self.evidence.cache)

    def test_title_states_and_allowlisted_fields(self):
        for extra, expected in [(b"", "absent"), (b"&t=", "empty"),
                                (b"&t=Claude", "generic"), (b"&t=PRIVATE", "SENSITIVE"),
                                (b"&t=Claude&t=PRIVATE", "SENSITIVE")]:
            result = hw.sift(io.BytesIO(pixel(extra=extra + b"&PRIVATE=token&fad=&fvch=abc")),
                             detailed=True)
            self.assertIn("title (t) " + expected, result[2])
            self.assertIn("GPU (fvch)", result[2])
            self.assertNotIn("audio", result[2])
            self.assertNotRegex(str(result), "PRIVATE|SECRET|CANARY|token|abc")
        with self.assertRaises(ValueError):
            hw.sift(io.BytesIO(pixel(extra=b"&x=1" * 513)))

    def test_private_title_reveal_and_report_separation(self):
        from contextlib import redirect_stdout, redirect_stderr
        from unittest.mock import patch
        folder = self.evidence.claude / "Cache/Cache_Data"
        folder.mkdir(parents=True)
        (folder / "a_0").write_bytes(pixel(extra=b"&t=PRIVATE%0A%1B%5B2J"))
        (folder / "b_0").write_bytes(pixel(extra=b"&t=New+session+-+Claude"))
        target = self.home / "local.jsonl"
        args = ["hw", "--scan", "--fields", "--reveal-titles", "--save", str(target)]
        output = io.StringIO()
        with patch.object(sys, "argv", args), patch.object(Path, "home", return_value=self.home), \
                patch("harnesswatch.sys", platform="darwin", stdout=output):
            with redirect_stdout(output), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                hw.main()
            self.assertFalse(target.exists())
            with patch.object(output, "isatty", return_value=True), redirect_stdout(output):
                self.assertEqual(hw.main(), 0)
            self.assertIn(r"PRIVATE\n\u001b", output.getvalue())
            self.assertNotIn("\x1b", output.getvalue())
            self.assertIn("New session - Claude", output.getvalue())
            saved = target.read_text()
            self.assertIn("SENSITIVE", saved)
            self.assertNotRegex(saved, "PRIVATE|New session|CANARY|SECRET|local_title")
            preview = io.StringIO()
            with redirect_stdout(preview):
                hw.reports.review(target)
            self.assertIn("title (t) generic", preview.getvalue())
            self.assertIn("SENSITIVE possible chat title", preview.getvalue())
            self.assertIn("user ID (ui)", preview.getvalue())
            self.assertNotRegex(preview.getvalue(), "PRIVATE|New session|CANARY|SECRET|local_title")

    def test_incremental_logs_and_rotation(self):
        log = self.home / "Library/Logs/Antigravity/language_server.log"
        log.parent.mkdir(parents=True)
        record = "client.go:93] Clearcut responded with HTTP code: 503"
        log.write_text(record)
        self.evidence.logs()
        self.assertNotIn("Clearcut", str(self.events))
        with log.open("a") as f:
            f.write(" PRIVATE\n")
        self.evidence.logs()
        self.evidence.logs()
        log.rename(log.with_suffix(".old"))
        log.write_text(record + "\n")
        self.evidence.logs()
        self.assertEqual(str(self.events).count("Clearcut HTTP 503"), 2)
        self.assertNotIn("PRIVATE", str(self.events))

    def test_adapter_logs_and_transcript_are_distinct(self):
        db = self.home / ".codex/logs_2.sqlite"
        db.parent.mkdir()
        con = sqlite3.connect(db)
        self.addCleanup(con.close)
        con.execute("create table logs(id integer primary key,ts,target,level,feedback_log_body)")
        adapter = "statsig_client::adapters::event_logging::http_event_logging_adapter"
        response = "received Statsig event logging response status=202 body_size=16 SECRET"
        post = 'sending Statsig event logging request method=POST scheme="https" host="ab.chatgpt.com" path="/v1/rgstr" PRIVATE'
        con.executemany("insert into logs(ts,target,level,feedback_log_body) values(1,?,'DEBUG',?)",
                        [(adapter, post), (adapter, response), ("transcript", response)])
        con.commit()
        self.evidence.statsig()
        self.evidence.statsig()
        self.assertEqual(len(self.events), 2)
        self.assertIn("HTTP 202 (accepted) | 1 records", str(self.events))
        self.assertNotRegex(str(self.events), "SECRET|PRIVATE")

    def test_unstructured_marker_text_is_not_evidence(self):
        folder = self.evidence.claude / "Local Storage/leveldb"
        folder.mkdir(parents=True)
        (folder / "old.log").write_bytes(b"cai_glistening_summit.next SECRET")
        self.evidence.summit()
        self.evidence.summit()
        self.assertEqual(len(self.events), 1)
        self.assertIn("GAP", str(self.events))
        self.assertNotIn("SECRET", str(self.events))
        (folder / "old.ldb").write_bytes(b"not a database")
        self.evidence.summit()
        self.assertIn("GAP", str(self.events))

    def test_snappy_copy_and_bad_backreference(self):
        self.assertEqual(hw.snappy(bytes([6, 4, 65, 66, 1, 2])), b"ABABAB")
        with self.assertRaises(ValueError):
            hw.snappy(bytes([6, 4, 65, 66, 1, 9]))

    def test_amp_failure_and_umber_finch(self):
        amp = self.home / ".cache/amp/logs/cli.log"
        amp.parent.mkdir(parents=True)
        amp.write_text('{"message":"Failed to send telemetry","detail":"PRIVATE"}\n')
        claude = self.home / "Library/Logs/Claude/main.log"
        claude.parent.mkdir(parents=True)
        claude.write_text("2026-12-31 13:10:30 [info] [umber-finch] worker forked\n")
        self.evidence.logs()
        self.assertIn("telemetry send failed", str(self.events))
        self.assertIn("worker started", str(self.events))
        self.assertNotIn("PRIVATE", str(self.events))

    def test_cli_baseline_private_no_overwrite(self):
        src = self.home / "sample"
        src.write_text(json.dumps(["2026-12-31T14:00:00", "amp.21", "tcp4",
                                   "9999", "34.54.147.251", "443", 11, 41]) + "\n")
        dest = self.home / "output.jsonl"
        cmd = [sys.executable, "-B", hw.__file__, "--replay", str(src), "--save", str(dest)]
        subprocess.run(cmd, check=True, capture_output=True)
        self.assertEqual(os.stat(dest).st_mode & 0o777, 0o600)
        self.assertEqual(hw.baseline(dest), {("Amp", "34.54.147.251", 443)})
        original = dest.read_bytes()
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        self.assertEqual(dest.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
