"""Offline Windows ABI and policy cases plus a native-only filesystem check."""
import contextlib
import ctypes as c
import json
from pathlib import Path
import os
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch

import harnesswatch as hw
import portable
import reports
import windowsfiles
import windowswatch as win


class WindowsTests(unittest.TestCase):
    v4 = struct.pack("<II4s4s4s4sI", 1, 5, b"\x7f\0\0\1", b"\x40\0\0\0",
                     b"\x01"*4, b"\x01\xbb\0\0", 33)
    v6 = struct.pack("<I16sI4s16sI4sII", 1, bytes(15)+b"\1", 0, b"\x40\0\0\0",
                     bytes.fromhex("26064700470000000000000000001111"), 0, b"\x01\xbb\0\0", 5, 33)

    def test_get_estats_only_uses_enabled_readings(self):
        tables = win.Tables.__new__(win.Tables)
        tables.ip = Mock()
        for v6, size in ((False, 20), (True, 52)):
            call = (tables.ip.GetPerTcp6ConnectionEStats if v6
                    else tables.ip.GetPerTcpConnectionEStats)
            key = bytes(range(size))
            def get(row, category, enabled, rv, rs, static, sv, ss, data, dv, ds):
                self.assertEqual(c.string_at(row, size), key)
                self.assertEqual((category, rv, rs, static, sv, ss, dv, ds),
                                 (1, 0, 1, None, 0, 0, 0, 96))
                c.memmove(enabled, bytes([flag]), 1)
                c.memmove(data, struct.pack("<QQQ", 2**45, 123, 2**42), 24)
                return error
            call.side_effect = get
            for flag, error in ((0, 0), (2, 0), (1, 87), (1, 0)):
                expected = (2**42, 2**45) if flag == 1 and not error else None
                self.assertEqual(tables.statistics(v6, key), expected)
            error = 5
            with self.assertRaises(PermissionError):
                tables.statistics(v6, key)
        self.assertEqual(len(tables.ip.mock_calls), 10)

    def module(self, v6, born=987654321, copies=1):
        prefix = self.v6 if v6 else self.v4
        return struct.pack("<I4x", copies) + copies * (
            prefix[4:] + struct.pack("<Q", born) + b"Z"*128)

    def tables(self):
        tables = Mock()
        tables.timestamp.return_value = 1000000000
        tables.owner.return_value = ("OpenCode", 22, False)
        tables.connections.side_effect = self.module
        tables.statistics.return_value = (20, 30)
        tables.read.side_effect = lambda v6: self.v6 if v6 else self.v4
        return tables

    def test_bind_and_estats_layouts(self):
        api = self.tables()
        sample = win.snapshot(api)
        self.assertEqual(sample.counter_coverage(), (2, 2))
        self.assertEqual(sample.coverage("win32")["bytes"]["status"], "sampled")
        self.assertEqual(set(sample.counters.values()), {(987654321, 20, 30)})
        self.assertEqual([call.args for call in api.statistics.call_args_list],
                         [(False, self.v4[4:24]), (True, self.v6[52:56]+self.v6[4:52])])
        for v6 in (True, False):
            data = self.module(v6, copies=2)
            for length in range(len(data)):
                with self.assertRaises(ValueError):
                    list(win.tcp_rows(data[:length], v6, False, module=True))
            self.assertEqual(len(list(win.tcp_rows(data, v6, False, module=True))), 2)

    def test_withhold_on_ambiguous_or_failed_read(self):
        for cause in ("missing", "unknown", "duplicate", "disabled", "denied", "rebound",
                      "replaced", "after error", "before process", "future", "foreign"):
            with self.subTest(cause=cause):
                api = self.tables()
                if cause == "missing":
                    api.connections.side_effect = PermissionError
                elif cause == "duplicate":
                    api.connections.side_effect = lambda v6: self.module(v6, copies=2)
                elif cause in ("unknown", "before process", "future"):
                    born = {"unknown": 0, "before process": 21, "future": 1000000001}[cause]
                    api.connections.side_effect = lambda v6: self.module(v6, born)
                elif cause == "foreign":
                    api.owner.return_value = None
                elif cause == "disabled":
                    api.statistics.return_value = None
                elif cause == "denied":
                    api.statistics.side_effect = PermissionError
                elif cause == "replaced":
                    api.owner.side_effect = [api.owner.return_value, ("OpenCode", 23, False)] * 2
                else:
                    api.connections.side_effect = [
                        item for v6 in (False, True) for item in
                        (self.module(v6), self.module(v6, 55) if cause == "rebound" else OSError())]
                sample = win.snapshot(api)
                self.assertFalse(sample.counters)
                self.assertEqual(len(sample.rows), 0 if cause in (
                    "before process", "future", "foreign") else 2)
                if cause in ("missing", "unknown", "duplicate", "before process", "future", "foreign"):
                    api.statistics.assert_not_called()
                if cause == "denied":
                    self.assertEqual(sample.counter_status, "permission denied")

    def conflicting_table(self, v6, module=True, reverse=False):
        source = self.v6 if v6 else self.v4
        record = source[4:]
        other = bytearray(record)
        struct.pack_into("<I", other, 48 if v6 else 0, 8)
        struct.pack_into("<I", other, 52 if v6 else 20, 44)
        trailer = struct.pack("<Q128x", 987654321) if module else b""
        first, last = (other, record) if reverse else (record, other)
        return struct.pack("<I4x" if module else "<I", 2) + first + trailer + last + trailer

    def test_conflicting_pids_with_different_states_withhold_peers(self):
        for module in (True, False):
            for reverse in (True, False):
                for foreign in (True, False):
                    api = self.tables()
                    def table(v6):
                        return self.conflicting_table(v6, module, reverse)
                    api.connections.side_effect = table if module else PermissionError
                    api.read.side_effect = table
                    api.owner.side_effect = lambda pid, _: (None if pid == 44 and foreign else
                                                          ("OpenCode" if pid == 33 else "Amp", 22, False))
                    sample = win.snapshot(api)
                    self.assertFalse(sample.rows or sample.socket_ids or sample.counters)
                    self.assertEqual(sample.unresolved, 2 if foreign else 4)
                    api.statistics.assert_not_called()

    def test_conflict_during_confirmation_withholds_estats(self):
        api = self.tables()
        api.connections.side_effect = [data for v6 in (False, True)
                                       for data in (self.module(v6), self.conflicting_table(v6))]
        sample = win.snapshot(api)
        self.assertEqual(sample.counter_coverage(), (0, 2))
        self.assertEqual(sample.unresolved, 2)
        self.assertEqual(api.statistics.call_count, 2)

    def test_denied_read_keeps_all_unique_bind_identities(self):
        raw = self.module(False, copies=2)
        other = bytearray(raw)
        struct.pack_into(">H", other, 8+160+8, 10000)
        api = self.tables()
        api.connections.side_effect = [bytes(other), bytes(4)]
        api.statistics.side_effect = PermissionError
        sample = win.snapshot(api)
        self.assertEqual(len(sample.socket_ids), 2)
        self.assertEqual(sample.counter_coverage(), (0, 2))
        api.statistics.assert_called_once()

    def test_windows_sampler_splits_reuse_even_without_readings(self):
        api = self.tables()
        frames, events = [], []
        for i, reading in enumerate(((20, 30), (23, 35), None, (200, 300)), 1):
            api.statistics.return_value = reading
            api.connections.side_effect = lambda v6: self.module(v6, 987654321 + (i >= 3))
            frames.append((i, 1., 1., "stamp", 1., None, False, True, win.snapshot(api)))
        def send(kind, app, detail, **fields):
            events.append(dict(event=kind, source="sampled", **fields))
        monitor = hw.Monitor(send)
        stream = iter(frames + [None])
        with patch.object(portable, "snapshots", return_value=contextlib.nullcontext(
                (lambda: next(stream), None))), patch.object(portable.time, "monotonic", return_value=1.):
            portable.watch(monitor, "win32", 0, hw.now)
        self.assertEqual((monitor.traffic["OpenCode"], monitor.received["OpenCode"]), (10, 6))
        self.assertEqual([e["sample"] for e in events if e["event"] == "FIRST"], [1, 1, 3, 3])
        self.assertNotIn("98765432", json.dumps(events))
        self.assertEqual((events[-1]["tcp_readings"], events[-1]["tcp_observations"]), (6, 8))
        values = reports.PeerBytes()
        first = next(e for e in events if e["event"] == "FIRST")
        values.record(first)
        self.assertIn("Windows EStats", values.describe())
        for invalid in (dict(protocol="udp4"), dict(source="events"), dict(counter_layer="linux-tcp-info")):
            with self.assertRaises(ValueError):
                values.record({**first, **invalid})

    def test_network_byte_order_and_lengths(self):
        self.assertEqual(list(win.rows(self.v4, False)),
                         [(33, ("127.0.0.1", 16384), ("1.1.1.1", 443))])
        self.assertEqual(list(win.rows(self.v6, True)),
                         [(33, ("::1", 16384), ("2606:4700:4700::1111", 443))])
        for data, v6 in ((self.v4, False), (self.v6, True)):
            for length in range(len(data)):
                with self.assertRaises(ValueError):
                    list(win.rows(data[:length], v6))

    def test_portable_coverage_and_refusal(self):
        class Tables:
            def timestamp(inner):
                return 123

            def read(inner, v6):
                return self.v6 if v6 else self.v4

            def owner(inner, pid, before):
                self.assertEqual((pid, before), (33, 123))
                if isinstance(inner.answer, Exception):
                    raise inner.answer
                return inner.answer

        api = Tables()
        for answer in (None, PermissionError(), ProcessLookupError(), (None, 1, False)):
            api.answer = answer
            sample = win.snapshot(api)
            self.assertFalse(sample.rows)
            self.assertEqual(sample.denied, 2 if isinstance(answer, PermissionError) else 0)
            self.assertEqual(sample.unresolved, 2 if isinstance(answer, ProcessLookupError) else 0)
        api.answer = ("Codex", 22, True)
        sample = win.snapshot(api)
        self.assertEqual(len(sample.rows), 2)
        self.assertEqual({r[-1] for r in sample.rows}, {"shared ChatGPT host"})
        caps = sample.coverage("win32")
        for feature in ("udp4", "udp6", "bytes", "direction", "deny", "inspection"):
            self.assertEqual(caps[feature]["status"], "unavailable")

    def test_local_and_unaddressed_windows_rows(self):
        for data, v6, offset, local in ((self.v4, False, 16, b"\x7f\0\0\1"),
                                        (self.v6, True, 28, bytes(15)+b"\1")):
            raw = bytearray(data)
            raw[offset:offset+len(local)] = local
            self.assertEqual(list(win.rows(bytes(raw), v6)), [])
            self.assertEqual(len(list(win.rows(bytes(raw), v6, include_local=True))), 1)
            raw[offset:offset+len(local)] = bytes(len(local))
            self.assertEqual(list(win.rows(bytes(raw), v6, include_local=True)), [])

    def test_binding_scope_ownership_and_layout(self):
        raw = {False: struct.pack("<II4sI", 1, 0, b"\x01\xbb\0\0", 55),
               True: struct.pack("<I16sI4sI", 1, bytes(16), 3, b"\x01\xbb\0\0", 55)}
        for v6, data in raw.items():
            self.assertEqual(list(win.udp_rows(data, v6)), [(55, None, None)])
            for size in range(len(data)):
                with self.assertRaises(ValueError):
                    list(win.udp_rows(data[:size], v6))
            for invalid in (data[:-4] + bytes(4), data[:-8] + bytes(4) + data[-4:]):
                self.assertEqual(list(win.udp_rows(invalid, v6)), [])

        class Tables:
            answer = ("Codex", 22, True)
            reads = 0
            def timestamp(inner):
                return 45
            def read(inner, v6, udp=False):
                if not udp:
                    return bytes(4)
                inner.reads += 1
                return raw[v6]
            def owner(inner, pid, before):
                self.assertEqual((pid, before), (55, 45))
                if isinstance(inner.answer, Exception):
                    raise inner.answer
                return inner.answer

        api = Tables()
        self.assertFalse(win.snapshot(api).bindings)
        self.assertEqual(api.reads, 0)
        sample = win.snapshot(api, include_local=True)
        self.assertFalse(sample.rows)
        self.assertEqual(sample.binding_counts(), [["shared ChatGPT host", proto, 1]
                                                   for proto in ("udp4", "udp6")])
        self.assertEqual(sample.coverage("win32")["udp4"]["status"], "unavailable")
        self.assertEqual(sample.coverage("win32")["udp4-bindings"]["status"], "sampled")
        for answer in (PermissionError(), ProcessLookupError(), None):
            api.answer = answer
            self.assertFalse(win.snapshot(api, include_local=True).bindings)

    def test_exact_process_names(self):
        for value in ("AmpTool.exe", "ClaudeNotes.exe", "language_server.exe", "node.exe", "Electron.exe",
                      "agent.exe", "agent-host.exe", "cursor-agent-old.exe", "grok.exe.bak", "grok-windows-x86_64.exe",
                      r"C:\.grok\downloads\grok-linux-x86_64.exe", "cursor", "grok", "Cursor Helper.exe"):
            self.assertIsNone(win.identify(value))
        self.assertEqual(win.identify(r"C:\apps\Cursor.exe"), "Cursor")
        self.assertEqual(win.identify(r"C:\apps\CURSOR-AGENT.EXE"), "Cursor")
        self.assertEqual(win.identify(r"C:\apps\Grok.exe"), "Grok")
        self.assertEqual(win.identify(r"C:\user\.grok\downloads\grok-windows-x86_64.exe"), "Grok")
        self.assertEqual(win.identify(r"C:\apps\CODEX.EXE"), "Codex")
        self.assertEqual(win.identify(r"C:\apps\opencode.exe"), "OpenCode")
        self.assertIsNone(win.identify("opencode-helper.exe"))

    def test_history_rechecks_existing_handle_without_reopening_path(self):
        crt = Mock()
        crt.get_osfhandle.return_value = 99
        with patch.dict("sys.modules", msvcrt=crt), patch.object(windowsfiles, "Api") as api, \
                patch.object(windowsfiles, "log_identity") as identity, \
                patch.object(windowsfiles, "history_security", side_effect=PermissionError) as security:
            with self.assertRaises(PermissionError):
                windowsfiles.check_history(4)
            crt.get_osfhandle.assert_called_once_with(4)
            identity.assert_called_once_with(api.return_value, 99)
            security.assert_called_once_with(api.return_value, 99)

    def test_history_rejects_owner_or_dacl_drift_and_frees_descriptors(self):
        api = Mock()
        expected = c.create_unicode_buffer("owner-only")
        altered = c.create_unicode_buffer("owner-plus-other")
        info = c.create_unicode_buffer("raw")
        def get(handle, kind, flags, owner, group, acl, audit, descriptor):
            self.assertEqual((kind, flags), (1, 5))
            descriptor._obj.value = c.addressof(info)
            return 0

        def convert(descriptor, revision, flags, output, length):
            self.assertEqual((revision, flags), (1, 5))
            output._obj.value = c.addressof(value if descriptor.value == c.addressof(info) else expected)
            return 1

        with patch.object(windowsfiles, "descriptor", return_value=win.PTR(121)), patch.object(
                windowsfiles, "function", side_effect=lambda lib, name, *_: get if name == "GetSecurityInfo" else convert):
            value = expected
            windowsfiles.history_security(api, 1)
            self.assertEqual(api.free.call_count, 4)
            value = altered
            with self.assertRaises(PermissionError):
                windowsfiles.history_security(api, 1)
            self.assertEqual(api.free.call_count, 8)

    def test_only_local_paths(self):
        for path in (r"\\server\share\file", r"\\?\C:\file", r"\\.\pipe\test",
                     r"C:\x\..\escape", r"C:file", r"C:\dir\file:stream", "bad."):
            with self.assertRaises(ValueError):
                windowsfiles.parts(path, r"C:\data")
        self.assertEqual(windowsfiles.parts("report", r"C:\data"), ("C:\\", r"data\report"))

    @unittest.skipUnless(os.name == "nt", "requires Windows and local NTFS")
    def test_windows_native_reports(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            for frozen in (False, True):
                path = Path(d) / str(frozen)
                with reports.private_file(path, frozen=frozen) as stream:
                    stream.write("data")
                with self.assertRaises(FileExistsError):
                    reports.private_file(path)
                with reports.regular_input(path) as stream:
                    self.assertEqual(stream.read(), b"data")
                if frozen:
                    with self.assertRaises(PermissionError):
                        path.open("ab")

            target = Path(d) / "target"
            target.mkdir()
            (target / "existing").write_bytes(b"private")
            link = Path(d) / "junction"
            subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", "junction", "target"],
                           cwd=d, check=True, capture_output=True)
            self.assertEqual((link / "existing").read_bytes(), b"private")
            with self.assertRaises(OSError), reports.regular_input(link / "existing"):
                self.fail("read through NTFS junction")
            with self.assertRaises(OSError), reports.private_file(link / "new"):
                self.fail("created file through NTFS junction")
            self.assertFalse((target / "new").exists())
