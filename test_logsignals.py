import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import harnesswatch as hw
import logsignals


class LogSignalsTests(unittest.TestCase):
    def check(self, app, raw):
        return logsignals.signals(app, raw, 0, len(raw))

    def test_amp_requires_one_top_level_message(self):
        event = b'"message":"Failed to send telemetry"'
        raw = b"\n".join((
            b"{" + event + b"}",
            b'{"detail":{"nested":{' + event + b'}}}',
            b'{"message":{' + event + b'}}',
            b"transcript {" + event + b"}",
            b'{"message":"not this",' + event + b'}',
            b"{" + event + b"} trailing",
            b"{" + event + b"}",
            b"",
        ))
        self.assertEqual(self.check("Amp", raw), ({"": 2}, 2))

    def test_go_status_needs_a_complete_message_prefix_and_valid_code(self):
        msg = b"client.go:93] Clearcut responded with HTTP code: "
        header = b"I1231 23:55:00.123456  437 "
        raw = b"\n".join((
            header + msg + b"503",
            b"ERROR: logging before logger.Init: " + header + b"clearcut_" + msg + b"200",
            b'{"text":"' + msg + b'503"}',
            b"transcript " + header + msg + b"200",
            b"fakeclient.go:93] Clearcut responded with HTTP code: 200",
            msg + b"2000", msg + b"999", msg + b"000", msg + b"503evil", b"",
        ))
        self.assertEqual(self.check("Antigravity", raw), ({"503": 1, "200": 1}, 0))

    def test_opencode_catalog_transport_failure_is_not_a_telemetry_mention(self):
        line = (b'timestamp=2026-01-01T00:00:00.123Z level=ERROR run=abcdef12 '
                b'message="Failed to fetch models.dev" cause="Cause([Fail(HttpClientError: '
                b'Transport error (GET https://models.dev/api.json) CANARY"')
        lines = [line, b"transcript " + line, line.replace(b"GET", b"POST"),
                 line.replace(b"models.dev/", b"models.dev.invalid/"),
                 line.replace(b"api.json", b"api.json?token=CANARY"),
                 b'message="File read" file=telemetry.js', b""]
        self.assertEqual(self.check("OpenCode", b"\n".join(lines)), ({"catalog-fetch-failed": 1}, 0))

    def test_opencode_new_catalog_uses_the_get_host_not_the_error_label(self):
        row = (b'timestamp=2026-01-01T00:00:00.123Z level=ERROR run=abcdef12 '
               b'message="Failed to fetch models.dev" cause="Cause([Fail(HttpClientError: '
               b'Transport error (GET https://models.opencode.ai/api.json) CANARY"')
        lines = [row, row.replace(b"models.opencode.ai", b"models.dev"),
                 row.replace(b".ai/", b".ai.example/"), row.replace(b".ai/", b".ai@other.example/"),
                 row.replace(b"GET ", b"POST "), row.replace(b".json)", b".json?CANARY)"),
                 row.replace(b"models.opencode.ai", b"opencode.ai"), b"transcript " + row, b""]
        self.assertEqual(self.check("OpenCode", b"\n".join(lines)),
                         ({"opencode-catalog-fetch-failed": 1, "catalog-fetch-failed": 1}, 0))

    def test_opencode_stream_history_and_split_line_keep_only_agent_kind(self):
        title = (b'timestamp=2026-01-01T00:00:00.123Z level=INFO run=abcdef12 '
                 b'message=stream providerID=CANARY modelID=CANARY/name:v1 '
                 b'session.id=ses_000000123456CANARY12345678 small=true agent=title mode=primary')
        build = title.replace(b"true agent=title", b"false agent=build").replace(b".123Z", b".456Z")
        rejected = [b"transcript " + title, title.replace(b"INFO", b"WARN"),
                    title.replace(b"agent=title", b"agent=title-helper"),
                    title.replace(b"small=true", b"small=false"), build.replace(b"false", b"true"),
                    title.replace(b"ses_", b"msg_"), title.replace(b"session.id", b"sessionXid"),
                    title.replace(b"providerID=", b"providerID=a?"), build.replace(b"primary", b"custom"),
                    title + b" agent=other", title.replace(b"modelID=", b"modelID=\"quoted\" ")]
        self.assertEqual(self.check("OpenCode", b"\n".join(rejected) + b"\n"), ({}, 0))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            log = root / ".local/share/opencode/log/opencode.log"
            log.parent.mkdir(parents=True)
            log.write_bytes(title + b"\r\n" + build[:-4])
            seen = []
            def capture(kind, app, detail, **fields):
                if app == "OpenCode":
                    seen.append((kind, detail, fields))
            reader = hw.Evidence(root, capture, opencode_only=True)
            self.addCleanup(reader.close)
            reader.logs()
            self.assertEqual(len(seen), 1)
            with log.open("ab") as handle:
                handle.write(build[-4:] + b"\n")
            reader.logs()
            reader.logs()
            self.assertEqual([(k, f["signal"], f["entries"]) for k, _, f in seen],
                             [("HISTORY", "stream-title", 1), ("LOG", "stream-build", 1)])
            self.assertIn("prompt", seen[0][1])
            self.assertIn("local paths", seen[1][1])
            self.assertEqual(seen[1][2]["latest_record"], "2026-01-01T00:00:00.456Z")
            self.assertTrue(all("send unverified" in detail for _, detail, _ in seen))
            self.assertNotRegex(str(seen) + str(reader.offsets), "CANARY|ses_|abcdef12")

    def test_opencode_ranges_only_cover_matching_valid_records(self):
        line = (b'timestamp=2026-01-02T00:00:00.123Z level=ERROR run=abcdef12 '
                b'message="Failed to fetch models.dev" cause="Cause([Fail(HttpClientError: '
                b'Transport error (GET https://models.dev/api.json) CANARY"\n')
        dates = {}
        data = (line + line.replace(b"01-02", b"01-01") + line.replace(b"01-02", b"02-31")
                + line.replace(b"01-02", b"03-01").replace(b"GET", b"POST"))
        self.assertEqual(logsignals.signals("OpenCode", data, 0, len(data), dates),
                         ({"catalog-fetch-failed": 2}, 1))
        self.assertEqual(dates, {"catalog-fetch-failed": ("2026-01-01T00:00:00.123Z",
                                                         "2026-01-02T00:00:00.123Z")})

    def test_opencode_runtime_grouping_and_minimization(self):
        row = (b'timestamp=2026-01-01T00:00:00.123Z level=INFO run=abcdef12 '
               b'message="llm runtime selected" llm.runtime=ai-sdk llm.provider=opencode '
               b'llm.model=CANARY/name:v1 sessionID=CANARY')
        other = row.replace(b"opencode", b"privateCANARY").replace(b"ai-sdk", b"native")
        rejected = [b"quoted " + row, row.replace(b"INFO", b"DEBUG"),
                    row.replace(b"llm.model", b"llm.other"), row.replace(b"ai-sdk", b"unknown"),
                    row.replace(b"opencode", b"opencode?key=CANARY"),
                    row.replace(b"selected", b"selected later"), row.replace(b"llm.provider=", b"")]
        self.assertEqual(self.check("OpenCode", b"\n".join(rejected) + b"\n"), ({}, 0))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / ".local/share/opencode/log/opencode.log"
            path.parent.mkdir(parents=True)
            path.write_bytes(row + b"\n" + row.replace(b"opencode", b"opencode-go") + b"\n" + other)
            seen = []
            def capture(kind, app, detail, **fields):
                if app == "OpenCode":
                    seen.append((kind, detail, fields))
            reader = hw.Evidence(root, capture)
            self.addCleanup(reader.close)
            reader.logs()
            with path.open("ab") as handle:
                handle.write(b"\n")
            reader.logs()
            reader.logs()
            self.assertEqual([(k, f["signal"], f["entries"]) for k, _, f in seen], [
                ("HISTORY", "runtime-opencode-prefix", 2), ("LOG", "runtime-other-provider", 1)])
            self.assertNotIn("CANARY", str(seen) + str(reader.offsets))
            self.assertIn("possible project", seen[0][1])
            self.assertTrue(all("send unverified" in detail for _, detail, _ in seen))

    def test_opencode_share_lifecycle_private_and_not_replayed(self):
        header = b'timestamp=2026-01-01T00:00:00.123Z level=INFO run=abcdef12 message='
        session = b' sessionID=ses_000000123456CANARY12345678'
        create = header + b'"creating share"' + session
        sync = header + b'"full sync"' + session
        error = header.replace(b"INFO", b"ERROR") + b'"share flush failed"' + session
        response = (header.replace(b"INFO", b"WARN") + b'"failed to sync share"' + session
                    + b' shareID=CANARY status=503')
        remove = header + b'"removing share"' + session
        rejected = [b"quoted " + create, sync.replace(b"ses_", b"msg_"),
                    create.replace(b"INFO", b"WARN"), sync + b"X",
                    header + b'"full sync"', header + b'"creating share now"' + session,
                    response.replace(b"503", b"201"), response + b"0",
                    response.replace(b"shareID=", b"url="), error.replace(b"ERROR", b"INFO")]
        self.assertEqual(self.check("OpenCode", b"\n".join(rejected) + b"\n"), ({}, 0))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / ".local/share/opencode/log/opencode.log"
            path.parent.mkdir(parents=True)
            path.write_bytes(create + b"\n" + sync)
            seen = []
            def capture(kind, app, detail, **fields):
                if app == "OpenCode":
                    seen.append((kind, detail, fields))
            reader = hw.Evidence(root, capture)
            self.addCleanup(reader.close)
            reader.logs()
            with path.open("ab") as handle:
                handle.write(b"\n" + response + b"\n" + error + b' cause="CANARY"\n' +
                             error.replace(b"flush", b"full sync") + b"\n" + remove + b"\n")
            reader.logs()
            reader.logs()
            self.assertEqual([(k, f["signal"], f["entries"]) for k, _, f in seen], [
                ("HISTORY", "share-create", 1), ("LOG", "share-sync", 1),
                ("LOG", "share-sync-http-error", 1), ("LOG", "share-sync-error", 2),
                ("LOG", "share-remove", 1)])
            self.assertNotIn("CANARY", str(seen) + str(reader.offsets))
            self.assertIn("delivery unknown", seen[1][1])
            self.assertIn("logged 2026-01-01T00:00:00.123Z", seen[1][1])
            self.assertEqual(seen[1][2]["latest_record"], "2026-01-01T00:00:00.123Z")
            self.assertIn("removal unconfirmed", seen[-1][1])

    def test_worker_start_is_not_a_text_mention(self):
        header = b"2026-12-31 13:10:30.455 [info] "
        msg = b"[umber-finch] worker forked"
        raw = b"\n".join((header + msg, header + b"quoted " + msg,
                          header + msg + b"Elsewhere", msg, b""))
        self.assertEqual(self.check("Claude", raw), ({"": 1}, 0))

    def test_tail_boundary_cannot_promote_a_substring(self):
        line = b'{"message":"Failed to send telemetry"}\n'
        with tempfile.TemporaryFile() as f, patch("logsignals.READ_LIMIT", 2 * len(line)):
            f.write(b"transcript " + line + line)
            f.flush()
            cursor, counts, _, omitted, _ = logsignals.read(f, "Amp", None, b"fixture")
            self.assertEqual(counts, {"": 1})
            self.assertEqual(omitted, len(line) + len(b"transcript "))
            self.assertFalse(logsignals.read(f, "Amp", cursor, b"fixture")[1])
            f.seek(0)
            f.write(b"prefix line\n" + line + line)
            f.truncate()
            f.flush()
            self.assertEqual(logsignals.read(f, "Amp", None, b"fixture")[1], {"": 2})

    def test_short_read_does_not_advance_the_cursor(self):
        with tempfile.TemporaryFile() as f:
            f.write(b'{"message":"Failed to send telemetry"}\n')
            f.flush()
            with patch.object(f, "read", return_value=b""):
                with self.assertRaises(OSError):
                    logsignals.read(f, "Amp", None, b"fixture")
            self.assertEqual(logsignals.read(f, "Amp", None, b"fixture")[1], {"": 1})

    def test_same_inode_longer_rewrite_restarts_as_history_without_leaking_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / ".cache/amp/logs/cli.log"
            path.parent.mkdir(parents=True)
            path.write_text('{"message":"ignored"}\n')
            seen = []
            reader = hw.Evidence(root, lambda *args, **fields: seen.append((args, fields)))
            self.addCleanup(reader.close)
            reader.logs()
            path.write_text('{"message":"Failed to send telemetry","secret":"CANARY"}\n')
            reader.logs()
            reader.logs()
            self.assertEqual([event[0] for event, _ in seen if event[1] == "Amp"], ["HISTORY"])
            self.assertEqual(sum(data.get("log_change") == "rewritten" for _, data in seen), 1)
            self.assertNotIn("CANARY", str(seen) + str(reader.offsets))
            path.write_bytes(b"")
            reader.logs()
            self.assertEqual(sum(data.get("log_change") == "truncated" for _, data in seen), 1)
            path.write_text('{"message":"Failed to send telemetry"}\n')
            reader.logs()
            self.assertEqual([a[0] for a, _ in seen if a[1] == "Amp"], ["HISTORY", "LOG"])

    def test_oversize_or_invalid_candidates_warn_once_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / ".cache/amp/logs/cli.log"
            path.parent.mkdir(parents=True)
            path.write_bytes(b'{"message":"Failed to send telemetry","extra":"'
                             + b"x" * logsignals.RECORD_LIMIT + b'"}\n'
                             + b'{"message":"Failed to send telemetry", "detail":INVALID}\n')
            seen = []
            reader = hw.Evidence(root, lambda *args, **fields: seen.append((args, fields)))
            self.addCleanup(reader.close)
            logs = reader.readers()[0]
            logs()
            self.assertEqual(reader.health.snapshot()["Amp log"]["state"], "unavailable")
            logs()  # idle
            with path.open("ab") as f:
                f.write(b'{"message":"Failed to send telemetry"}')
            logs()  # incomplete
            row = reader.health.snapshot()["Amp log"]
            self.assertEqual(row["state"], "unavailable")
            self.assertIsNone(row["last_success_s"])
            self.assertFalse(any(a[0] == "RECOVER" for a, _ in seen))
            with path.open("ab") as f:
                f.write(b"\n")
            logs()
            self.assertEqual(reader.health.snapshot()["Amp log"]["state"], "checked")
            self.assertEqual(sum(a[0] == "RECOVER" for a, _ in seen), 1)
            self.assertEqual([f["skipped_candidates"] for _, f in seen if "skipped_candidates" in f], [2])
            self.assertEqual([event[0] for event, _ in seen if event[1] == "Amp"], ["LOG"])
            self.assertNotIn("INVALID", str(seen))
