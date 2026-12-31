"""Linux sock_diag ABI fixtures. None of these are live capture results."""
import contextlib
import errno
import io
import json
import socket
import struct
import unittest
from unittest.mock import MagicMock, patch

import harnesswatch as hw
import linuxdiag
import linuxwatch
import portable
import reports


LOCAL = ("10.1.2.3", 1234)
PEER = ("1.1.1.1", 443)
COOKIE = b"PRIVATE!"
ROW = ("OpenCode", (101, 87, 3, 15), "tcp4", (LOCAL, 57), PEER, "cli")


def reply(request, uid=42, inode=57, cookie=COOKIE, received=8, sent=21):
    msg = bytearray(72)
    msg[0] = request[16]
    msg[4:40] = request[24:60]
    msg[44:52] = cookie
    struct.pack_into("=IIII", msg, 56, 1111, 2222, uid, inode)
    # One unrelated, padded attribute followed by INET_DIAG_INFO.
    msg.extend(struct.pack("=HHB3x", 5, 8, 0))
    info = bytearray(232)
    struct.pack_into("=QQ", info, 120, 999, received)
    struct.pack_into("=QQ", info, 200, sent, 27)
    msg.extend(struct.pack("=HH", 4 + len(info), 2) + info)
    return struct.pack("=IHHII", 16 + len(msg), 20, 0, 1, 314) + msg


class DiagTests(unittest.TestCase):
    def setUp(self):
        self.request = linuxdiag.request(LOCAL, PEER, 1)

    def test_query_wire_format_and_exact_values(self):
        q = self.request
        self.assertEqual(len(q), 72)
        self.assertEqual(struct.unpack_from("=IHHIIBBBBI", q),
                         (72, 20, 1, 1, 0, 2, 6, 2, 0, 0xffffffff))
        self.assertEqual(q[24:32], bytes.fromhex("04d201bb0a010203"))
        self.assertEqual(q[44:60], b"\1" * 4 + bytes(12))
        self.assertEqual(q[-8:], b"\xff"*8)
        for local, peer in ((LOCAL, PEER), (("::1", 21), ("::1", 80)),
                            (("::ffff:10.1.2.3", 1234), PEER)):
            q = linuxdiag.request(local, peer, 1)
            self.assertEqual(q[16], 10 if ":" in local[0] else 2)
            if local[0].startswith("::ffff:"):
                self.assertEqual(q[44:60], bytes(10)+b"\xff\xff"+b"\1"*4)
            self.assertEqual(linuxdiag.decode(reply(q, received=0, sent=2**40), q, 42, 57),
                             (COOKIE, 0, 2**40))

    def test_reject_wrong_owner_tuple_and_ambiguous_or_short_values(self):
        q = self.request
        for data in (reply(q, uid=1), reply(q, inode=100), reply(q, cookie=bytes(8)),
                     reply(linuxdiag.request(LOCAL, ("1.1.1.1", 444), 1))):
            self.assertIsNone(linuxdiag.decode(data, q, 42, 57))
        data = bytearray(reply(q))
        for size in range(len(data)):
            with self.assertRaises(ValueError):
                linuxdiag.decode(data[:size], q, 42, 57)
        old = data[:96 + 4 + 128]
        struct.pack_into("=I", old, 0, len(old))
        struct.pack_into("=H", old, 96, 132)
        self.assertIsNone(linuxdiag.decode(old, q, 42, 57))
        duplicate = data + data[96:]
        struct.pack_into("=I", duplicate, 0, len(duplicate))
        with self.assertRaises(ValueError):
            linuxdiag.decode(duplicate, q, 42, 57)
        for offset in (0, 4, 6, 8, 89, 97):
            altered = bytearray(data)
            altered[offset] ^= 2 if offset == 6 else 0xff
            with self.assertRaises(ValueError):
                linuxdiag.decode(altered, q, 42, 57)

    def test_no_non_kernel_senders_or_truncated_frames(self):
        sock = MagicMock()
        sock.sendto.return_value = 72
        for flags, sender in ((0, (15, 0)), (getattr(socket, "MSG_TRUNC", 32), (0, 0))):
            sock.recvmsg.return_value = reply(self.request), [], flags, sender
            with self.assertRaises(ValueError):
                linuxdiag.read(sock, 1, LOCAL, PEER, 42, 57)
            sock.sendto.assert_called_with(self.request, (0, 0))
        error = struct.pack("=IHHIIi", 20, 2, 0, 1, 0, -errno.EACCES)
        with self.assertRaises(PermissionError):
            linuxdiag.decode(error, self.request, 42, 57)

    def test_failed_lookups_retain_peers_but_no_counts(self):
        from pathlib import Path
        sockets = {57: {("owner",): [Path("/unused/fd/9")]}}
        for error, status in ((PermissionError, "permission denied"), (TimeoutError, "unavailable")):
            sample = portable.Snapshot(rows={ROW})
            with patch.object(linuxdiag, "channel", side_effect=error):
                linuxwatch.measure_tcp(sample, sockets, 42, "ns")
            self.assertEqual(sample.coverage("linux")["bytes"]["status"], status)
            self.assertEqual(sample.rows, {ROW})
            self.assertEqual(sample.counters, {})
        for link, owner, matches in (("socket:[57]", ("owner",), 1),
                                     ("socket:[58]", ("owner",), 0),
                                     ("socket:[57]", ("reused",), 0)):
            sample = portable.Snapshot(rows={ROW})
            with patch.object(linuxdiag, "channel"), \
                    patch.object(linuxdiag, "read", return_value=(COOKIE, 0, 8)), \
                    patch.object(linuxwatch.os, "readlink", return_value=link), \
                    patch.object(linuxwatch, "identity", return_value=owner):
                linuxwatch.measure_tcp(sample, sockets, 42, "ns")
            self.assertEqual(sample.counter_coverage(), (matches, 1))

    def test_counter_batches_recheck_each_handle_and_discard_changed_process(self):
        from pathlib import Path
        sockets = {i: {("owner",): [Path(f"/task/fd/{i}")]} for i in range(17)}
        rows = {(*ROW[:3], (LOCAL, i), *ROW[4:]) for i in sockets}

        def link(path):
            return f"socket:[{path.name}]"

        for end in (None, PermissionError(), ("reused",), ("owner",)):
            sample = portable.Snapshot(rows=rows)
            with patch.object(linuxdiag, "channel"), \
                    patch.object(linuxdiag, "read", return_value=(COOKIE, 0, 8)), \
                    patch.object(linuxwatch.os, "readlink", side_effect=link) as links, \
                    patch.object(linuxwatch, "identity", side_effect=[end, ("owner",)]) as check:
                linuxwatch.measure_tcp(sample, sockets, 42, "ns")
            self.assertEqual(links.call_count, 17)
            self.assertEqual(check.call_count, 2)
            self.assertEqual(sample.counter_coverage(), (17 if end == ("owner",) else 1, 17))

    def test_counter_timeout_preserves_only_reconfirmed_rows(self):
        from pathlib import Path
        sockets = {i: {("owner",): [Path(f"/task/fd/{i}")]} for i in (57, 58)}
        sample = portable.Snapshot(rows={ROW, (*ROW[:3], (LOCAL, 58), *ROW[4:])})
        with patch.object(linuxdiag, "channel"), \
                patch.object(linuxdiag, "read", side_effect=[(COOKIE, 0, 8), TimeoutError()]), \
                patch.object(linuxwatch.os, "readlink", side_effect=lambda p: f"socket:[{p.name}]"), \
                patch.object(linuxwatch, "identity", return_value=("owner",)) as check:
            linuxwatch.measure_tcp(sample, sockets, 42, "ns")
        check.assert_called_once()
        self.assertEqual(sample.counter_coverage(), (1, 2))

    def test_replacement_no_bridge_and_private_display(self):
        events = []
        def send(kind, app, detail, **fields):
            events.append(dict(event=kind, app=app, **fields))
        monitor = hw.Monitor(send)
        snapshots = []
        for reading in ((COOKIE, 1, 2), (COOKIE, 6, 9), None, (b"REUSED!!", 70, 80)):
            snapshots.append(portable.Snapshot(rows={ROW}, protocols={"tcp4": "sampled"},
                             counters={ROW: reading} if reading else {},
                             counter_status="sampled" if reading else "unavailable"))
        # Use a deterministic stream here. Queue loss is exercised independently.
        frames = iter([(i, 1., 1., "stamp", 1., None, False, True, sample)
                       for i, sample in enumerate(snapshots, 1)] + [None])
        with patch.object(portable, "snapshots", return_value=contextlib.nullcontext(
                (lambda: next(frames), None))), patch.object(portable.time, "monotonic", return_value=1.):
            portable.watch(monitor, "linux", 0, hw.now)
        self.assertEqual((monitor.traffic["OpenCode"], monitor.received["OpenCode"]), (7, 5))
        self.assertEqual([r["flow"] for r in events if r["event"] == "FIRST"], [1, 2])
        self.assertNotIn("PRIVATE", json.dumps(events))
        self.assertNotIn("REUSED", json.dumps(events))
        self.assertEqual((events[-1]["tcp_readings"], events[-1]["tcp_observations"]), (3, 4))
        health = reports.CaptureHealth()
        health.record(events[-1])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            from collections import Counter
            health.show(Counter())
        self.assertIn("TCP rows without byte measurements 1", out.getvalue())
        with self.assertRaises(ValueError):
            health.record(dict(events[-1], tcp_readings=5))
        values = reports.PeerBytes()
        first = next(r for r in events if r["event"] == "FIRST")
        values.record(dict(first, source="sampled"))
        self.assertIn("Linux TCP_INFO", values.describe())
        with self.assertRaises(ValueError):
            values.record(dict(first, source="sampled", counter_layer="CANARY"))
