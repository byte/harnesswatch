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


FINAL = b"P 0 0\nEND\n"


class LinuxEventsTests(unittest.TestCase):
    def read(self, *chunks):
        proc = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(), wait=lambda **kw: 0)
        proc.stdout.fileno = lambda: 11
        with patch.object(events.select, "select", return_value=([11], [], [])), \
                patch.object(events.os, "read", side_effect=[*chunks, b""]):
            return list(events.feed(proc, 0, lambda: True, False))

    def test_exec_generation_and_cgroup_stay_local_and_separate(self):
        line = (frame().replace("E ", "U ") + " 1 ").encode()
        raw = line + b"!19001122:800000019\n"
        for version in events.SCOPED:
            rows = self.read(version + b"\n", raw + FINAL)
            self.assertEqual(rows[1]["lifetime"][-1], 19001122)
            self.assertEqual(rows[1]["task_group"], 800000019)
        for suffix in (b"", b"!1", b"!1:x", b"!-5:4", b"!4:18446744073709551616", b"!2:3 !5:6"):
            with self.assertRaises(engine.Unavailable):
                self.read(b"R5ST\n", line + suffix + b"\n" + FINAL)
        with self.assertRaises(engine.Unavailable):
            self.read(b"R4T\n", raw + FINAL)
        rows = self.read(b"R5ST\n", raw * 2 + raw.replace(b":800000019", b":800000020") +
                         raw.replace(b"!19001122", b"!19001123") + b"P 1 0\n" + raw +
                         raw.replace(b":800000019", b":0") + b"P 1 0\nEND\n")
        out = []
        monitor = hw.Monitor(lambda kind, app, detail, **data: out.append((kind, detail, data)))
        with patch.object(events, "helper", return_value=contextlib.nullcontext()), \
                patch.object(events, "feed", return_value=iter(rows)):
            events.watch(monitor, 0)
        owners = [item["subject"] for kind, _, item in out if kind == "TARGET"]
        self.assertEqual([(o["process"], o["cgroup_token"]) for o in owners],
                         [(1, 1), (1, 1), (1, 3), (4, 1), (5, 5), (5, None)])
        self.assertTrue(all(o["confidence"] == "name-only" for o in owners))
        for value in ("800000019", "800000020", "19001122", "19001123", "77777777", "88888888"):
            self.assertNotIn(value, str(out))

    def test_state_frames_require_negotiation_and_ordered_time(self):
        stamp = time.monotonic_ns()
        attempt = frame(app=1).replace(" 4 17 ", " 4 6 ").split()
        attempt[5] = str(stamp)
        attempt = (" ".join(attempt) + " -1 2.1.234 @998877\n").encode()
        ack = f"A {stamp} 998877 {stamp+1}\n".encode()
        close = ack.replace(b"A ", b"C ")
        rows = self.read(b"R4T\n", attempt + ack + close + FINAL)
        self.assertEqual(rows[1]["release"], "2.1.234")
        self.assertEqual([x["join"] for x in rows[1:-1]], [(stamp, 998877)] * 3)
        self.assertEqual([x["established"] for x in rows[2:-1]], [True, False])
        for invalid in (b"R3T\n" + ack, b"R3T\n" + attempt,
                        b"R4T\nC 2 1 1\n", b"R4\nA 1 0 3\n", b"R4\nC 1 42\n",
                        b"R4T\n" + attempt.replace(b"@998877", b"@-2")):
            with self.assertRaises(engine.Unavailable):
                self.read(invalid, FINAL)

    @unittest.skipIf(os.name == "nt", "POSIX report path")
    def test_tcp_lifecycle_review_is_socket_bound(self):
        def attempt(thread):
            parts = frame().replace(" 4 17 ", " 4 6 ").split() + ["-1", f"@{thread}"]
            return events.target(parts, False, b"R4T")

        def state(item, established):
            return dict(kind="transition", join=item["join"], established=established,
                        at=item["at"], kernel_delay_ms=1)

        first, second, lost = (attempt(i) for i in (998877, 998878, 998879))
        items = [dict(kind="ready", version=b"R4T"), first, second, state(second, False),
                 state(first, True), state(first, False), lost,
                 dict(kind="gap", reason="Linux ring overflow", count=1), state(lost, True)]
        with tempfile.TemporaryDirectory() as root:
            saved = Path(root).resolve() / "run"
            args = ["hw", "--backend", "events", "--save", str(saved)]
            with patch.object(sys, "platform", "linux"), patch.object(sys, "argv", args), \
                    patch.object(events, "helper", return_value=contextlib.nullcontext()), \
                    patch.object(events, "feed", return_value=iter(items)), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(hw.main(), 0)
            summary = "TCP tracked 3, established 1, closed 2"
            self.assertIn(summary, out.getvalue())
            self.assertNotIn('"thread"', saved.read_text())
            self.assertNotIn('"join"', saved.read_text())
            rows = list(reports.read(saved))
            self.assertEqual([(r["event"], r["flow"]) for r in rows if "tcp_state" in r],
                             [("CLOSED", 2), ("CONNECTED", 1), ("CLOSED", 1)])
            with contextlib.redirect_stdout(io.StringIO()) as review:
                reports.review(saved)
            self.assertIn(summary, review.getvalue())
            self.assertIn("1 closed without observed establishment", review.getvalue())
            coverage = [r["coverage"] for r in rows if "coverage" in r][-1]
            for key in ("open", "close"):
                self.assertEqual(coverage[key]["status"], "verified")
            target = next(r for r in rows if r["event"] == "TARGET")
            ack = next(r for r in rows if r["event"] == "CONNECTED")
            close = next(r for r in rows if r["event"] == "CLOSED" and r["flow"] == 1)
            for tail in ([ack, ack], [close, ack], [dict(ack, interval=2)], [dict(ack, app="Amp")],
                         [dict(ack, ip="8.8.8.8")], [dict(ack, flow=999)], [dict(ack, port=1)],
                         [dict(ack, source="sampled")], [dict(ack, tcp_state="closed")]):
                with patch.object(reports, "read", return_value=[target, *tail]):
                    with self.assertRaises(ValueError):
                        reports.review(saved)

    def test_bound_pending_connections_and_refuse_ambiguous_keys(self):
        def stream(same):
            first = events.target((frame().replace(" 4 17 ", " 4 6 ") + " -1 @88").split(),
                                  False, b"R4")
            join = first["join"]
            second = dict(first, join=join if same else (join[0], 99))
            yield dict(kind="ready", version=b"R4")
            yield first
            yield second
            yield dict(kind="transition", join=join, established=True)

        for same in (True, False):
            rows = []
            monitor = hw.Monitor(lambda kind, app, detail, **data: rows.append((kind, data)))
            with patch.object(events, "helper", return_value=contextlib.nullcontext()), \
                    patch.object(events, "feed", return_value=stream(same)), \
                    patch.object(events, "TRACK_LIMIT", 1):
                if same:
                    with self.assertRaises(engine.Unavailable):
                        events.watch(monitor, 0)
                else:
                    events.watch(monitor, 0)
                    self.assertEqual([x["interval"] for k, x in rows if k == "TARGET"], [1, 2])
                    self.assertEqual(monitor.losses["Linux state tracking reset"], 1)
            self.assertNotIn("CONNECTED", [k for k, _ in rows])
            self.assertTrue(any(k == "GAP" for k, _ in rows))

    def test_cursor_and_grok_ids_do_not_authorize_version_fields(self):
        for code, app in ((6, "Cursor"), (7, "Grok")):
            line = frame(app=code).replace("E ", "U ") + " 1"
            target = self.read(b"R5ST\n", (line + " !1:2\n").encode() + FINAL)[1]
            self.assertEqual(target["app"], app)
            self.assertNotIn("release", target)
            with self.assertRaises(engine.Unavailable):
                self.read(b"R5ST\n", (line + " 1.2.3 !1:2\n").encode() + FINAL)

    def test_numeric_claude_image_only_on_supported_helpers(self):
        parts = (frame(app=1).replace("E ", "U ") + " 1 2.1.234").split()
        self.assertEqual(events.target(parts, False, b"R3T")["release"], "2.1.234")
        for bad in ("01", "1.2.3.4", "BAD", "1.2.X", "1.2.12345678901", "1..2"):
            with self.assertRaises(ValueError):
                events.target(parts[:-1] + [bad], False, b"R3T")
        with self.assertRaises(ValueError):
            events.target(parts, False, b"R2T")
        parts[1] = "2"
        with self.assertRaises(ValueError):
            events.target(parts, False, b"R3T")

    @unittest.skipIf(os.name == "nt", "POSIX report path")
    def test_release_review_and_change_without_path(self):
        with tempfile.TemporaryDirectory() as root:
            pin = Path(root).resolve() / "pin"
            for version in ("2.1.234", "2.2.1"):
                saved = pin.with_name(version)
                args = ["hw", "--backend", "events", "--save", str(saved)]
                if pin.exists():
                    args += ["--baseline", str(pin)]
                parts = (frame(app=1).replace("E ", "U ") + " 5 " + version).split()
                items = [dict(kind="ready", version=b"R3T"), events.target(parts, False, b"R3T")]
                with patch.object(sys, "platform", "linux"), patch.object(sys, "argv", args), \
                        patch.object(events, "helper", return_value=contextlib.nullcontext()), \
                        patch.object(events, "feed", return_value=iter(items)), \
                        contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(hw.main(), 0)
                self.assertIn("version path " + version, out.getvalue())
                if not pin.exists():
                    with contextlib.redirect_stdout(io.StringIO()) as review:
                        reports.review(saved, pin)
                    self.assertIn("Linux version path", review.getvalue())
                    self.assertNotIn("/.local", pin.read_text())
                else:
                    self.assertIn("version changed", out.getvalue())
                row, = [r for r in reports.read(saved) if r["event"] == "TARGET"]
                for invalid in (dict(app="Amp"), dict(subject=dict(row["subject"], version="CANARY"))):
                    with patch.object(reports, "read", return_value=[dict(row, **invalid)]):
                        with self.assertRaises(ValueError):
                            reports.review(saved)

    def test_helper_capabilities_and_byte_framing(self):
        def record(operation, amount, tcp=True):
            item = frame().replace("E ", operation + " ")
            if tcp:
                item = item.replace(" 4 17 ", " 4 6 ")
            return f"{item} {amount}\n".encode()

        data = (record("E", -1) + record("W", 103) + record("D", 55)
                + record("U", 0, False) + record("U", -1, False))
        rows = self.read(b"R2T\n", data + b"P 0 0\nEND\n")
        self.assertEqual(rows[0]["version"], b"R2T")
        self.assertNotIn("tcp_bytes", rows[1])
        self.assertEqual((rows[2]["operation"], rows[2]["tcp_bytes"]), ("write", 103))
        self.assertEqual((rows[3]["operation"], rows[3]["tcp_bytes"]), ("read", 55))
        self.assertEqual(rows[4]["udp_attempted_bytes"], 0)
        self.assertNotIn("udp_attempted_bytes", rows[5])
        for bad in (record("W", 0), record("D", -1), record("W", 1, False), record("U", 3),
                    record("E", 0), record("U", 2**31, False), record("E", -1, False)):
            with self.assertRaises(engine.Unavailable):
                self.read(b"R2T\n", bad + FINAL)
        for prefix in (b"R\n", b"R2\n"):
            with self.assertRaises(engine.Unavailable):
                self.read(prefix, record("W", 5) + FINAL)
        caps = events.coverage({"udp4", "measured", "udp-bytes"}, True, b"R2")
        self.assertEqual(caps["tcp-bytes"]["status"], "unavailable")
        self.assertEqual(caps["udp-bytes"]["status"], "verified")
        self.assertEqual(events.coverage(version=b"R2T")["tcp-bytes"]["status"], "untested")

    @unittest.skipIf(os.name == "nt", "POSIX report path")
    def test_existing_peer_read_write_udp_and_no_fake_connect(self):
        with tempfile.TemporaryDirectory() as root:
            saved = Path(root).resolve() / "report"
            share = saved.with_name("share")
            pin = saved.with_name("pin")
            udp = events.target(frame().split(), False)
            tcp = dict(udp, protocol="tcp4")
            items = [dict(kind="ready", version=b"R2T"),
                     dict(tcp, operation="read", tcp_bytes=3),
                     dict(tcp, operation="write", tcp_bytes=7),
                     dict(tcp, operation="write", tcp_bytes=8),
                     dict(udp, udp_attempted_bytes=0), dict(udp)]
            with patch.object(sys, "platform", "linux"), \
                    patch.object(sys, "argv", ["hw", "--backend", "events", "--save", str(saved)]), \
                    patch.object(events, "helper", return_value=contextlib.nullcontext()), \
                    patch.object(events, "feed", return_value=iter(items)), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(hw.main(), 0)
            self.assertEqual(out.getvalue().count("TCP_IO"), 2)
            self.assertIn("2 outbound attempts", out.getvalue())
            rows = list(reports.read(saved))
            read, write, again = [r for r in rows if r["event"] == "TCP_IO"]
            self.assertEqual((read["direction"], write["direction"]), ("inbound", "outbound"))
            self.assertEqual(read["subject"], again["subject"])
            self.assertFalse(any("local_port" in r or "flow" in r for r in rows))
            with contextlib.redirect_stdout(io.StringIO()) as review:
                reports.review(saved, pin)
                reports.review(saved, share=share)
            for label in ("TCP written 15 B", "TCP read 3 B", "UDP attempted 0 B", "UDP sizes unknown"):
                self.assertIn(label, review.getvalue())
                self.assertIn(label, out.getvalue())
            self.assertIn("0 connect attempts", review.getvalue())
            self.assertNotIn("tcp_bytes", share.read_text() + pin.read_text())
            self.assertNotIn("1.1.1.1", share.read_text())
            for bad in (dict(operation="write"), dict(tcp_bytes=True), dict(tcp_bytes=0),
                        dict(protocol="udp4"), dict(flow=1), dict(event="TARGET"),
                        dict(udp_attempted_bytes=1), dict(sent_delta=0)):
                with patch.object(reports, "read", return_value=[dict(read, **bad)]):
                    with self.assertRaises(ValueError):
                        reports.review(saved)

    def test_buffered_event_across_clock_change_uses_receipt_time(self):
        stamp = time.monotonic_ns() + 1_000_000
        clock = SimpleNamespace(stamp=stamp, wall=1234567890)
        parts = frame().split()
        parts[5] = str(stamp - 10_000_000)
        row = events.target(parts, False, clock=clock, boundary=stamp)
        self.assertIn("reader receipt", row["time_basis"])
        self.assertEqual(row["at"], "2009-02-13T23:31:30+00:00")
        self.assertEqual(row["kernel_delay_ms"], 10)
        before = events.target(parts, False, clock=clock)
        self.assertEqual(before["at"], "2009-02-13T23:31:29.990000+00:00")
        self.assertNotIn("time_basis", before)

    def test_ring_and_clock_gaps_reset_identity_and_failed_stop_is_visible(self):
        def interrupted():
            yield dict(kind="ready", version=b"R3T", heartbeat=1.)
            yield events.target(frame().split(), False)
            yield dict(kind="gap", reason="Linux ring overflow", count=4)
            yield dict(kind="pulse", heartbeat=2.)
            yield events.target(frame().split(), False)
            yield dict(kind="interval", reason="possible sleep or resume", sleep_change_ms=700)
            yield dict(kind="pulse", heartbeat=3.)
            yield events.target(frame().split(), False)
            raise engine.Unavailable("collector exited")
        records = []
        def receive(kind, app, message, **fields):
            records.append(dict(kind=kind, **fields))
        with patch.object(events, "helper", return_value=contextlib.nullcontext()), \
                patch.object(events, "feed", return_value=interrupted()), self.assertRaises(engine.Unavailable):
            events.watch(hw.Monitor(receive), 0)
        self.assertEqual([(x["interval"], x["subject"]["process"]) for x in records
                          if x["kind"] == "TARGET"], [(1, 1), (2, 2), (3, 3)])
        self.assertEqual([x["interval"] for x in records if x["kind"] == "RECOVER"], [2, 3])
        self.assertEqual(records[-2]["coverage"]["collector"]["status"], "unavailable")
        self.assertEqual(records[-2]["losses"]["Linux ring overflow"], 4)
        self.assertEqual(records[-1]["last_heartbeat"], 3.)

    @unittest.skipIf(os.name == "nt", "POSIX report path")
    def test_baseline_warns_once_on_missing_meter_and_defers_idle_protocols(self):
        with tempfile.TemporaryDirectory() as root:
            pin = Path(root).resolve() / "pin"
            for name, tag in (("original", b"R3T"), ("quiet", b"R3T"), ("udp", b"R3")):
                path = pin.with_name(name)
                args = ["hw", "--backend", "events", "--save", str(path)]
                if pin.exists():
                    args += ["--baseline", str(pin)]
                items = [dict(kind="ready", version=tag)]
                if name != "quiet":
                    items.append(dict(events.target(frame().split(), False), udp_attempted_bytes=1))
                if name == "original":
                    items.append(dict(events.target(frame().split(), False), protocol="tcp4",
                                      tcp_bytes=1, operation="write"))
                with patch.object(sys, "platform", "linux"), patch.object(sys, "argv", args), \
                        patch.object(events, "helper", return_value=contextlib.nullcontext()), \
                        patch.object(events, "feed", return_value=iter(items)), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(hw.main(), 0)
                with contextlib.redirect_stdout(io.StringIO()) as review:
                    reports.review(path, pin=pin if name == "original" else None)
                rows = list(reports.read(path))
                ready, = [r for r in rows if r["detail"].startswith("LIVE events")]
                final, = [r for r in rows if "active" in r]
                if name == "quiet":
                    self.assertNotIn("changes", ready)
                    self.assertIn("tcp4 observation changed from verified to untested", final["changes"])
                if name == "udp":
                    alert = "tcp-bytes observation changed from verified to unavailable"
                    self.assertIn(alert, ready["changes"])
                    self.assertNotIn(alert, final.get("changes", []))
                    self.assertIn(alert, review.getvalue())

    def test_framing_and_overflow_delta(self):
        seq = self.read(b"R\n", b"P 1", b"1 1\nP 11 1\nP 14 1\nEND\n")
        self.assertEqual([(x["reason"], x["count"]) for x in seq if x["kind"] == "gap"],
                         [("Linux ring overflow", 11), ("Linux target incomplete", 1),
                          ("Linux ring overflow", 3)])

    def test_stop_requires_final_loss_snapshot_after_last_record(self):
        for header, tail in ((b"R\n", b""), (b"R\nP 0 0\n", b""),
                             (b"R\n", b"P 0 0\n" + (frame("127.0.0.1") + "\n").encode()),
                             (b"R4T\n", b"P 0 0\nC 1 2 3\n")):
            with self.assertRaisesRegex(engine.Unavailable, "final loss counters"):
                self.read(header, tail + b"END\n")
        rows = self.read(b"R\n", b"P 2 ", b"1\nEN", b"D\n")
        self.assertEqual([x["count"] for x in rows if x["kind"] == "gap"], [2, 1])
        self.assertEqual(rows[-1]["kind"], "pulse")

    def test_incomplete_or_untrusted_stream_fails_closed(self):
        for chunks in ((), (b"R\n",), (b"CANARY\n",), (b"R\n", b"P 3 1\nP 2 1\nEND\n"),
                       (b"R\n", FINAL + b"X\n"), (b"R\n", b"X"*257),
                       (b"R\n", (frame(app=8) + "\n").encode() + FINAL),
                       (b"R\n", (frame("::1") + "\n").encode() + FINAL)):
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
