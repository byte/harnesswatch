"""Offline Windows ABI and policy cases plus a native-only filesystem check."""
from pathlib import Path
import os
import struct
import tempfile
import unittest

import windowsfiles
import windowswatch as win


class WindowsTests(unittest.TestCase):
    v4 = struct.pack("<II4s4s4s4sI", 1, 5, b"\x7f\0\0\1", b"\x40\0\0\0",
                     b"\x01"*4, b"\x01\xbb\0\0", 33)
    v6 = struct.pack("<I16sI4s16sI4sII", 1, bytes(15)+b"\1", 0, b"\x40\0\0\0",
                     bytes.fromhex("26064700470000000000000000001111"), 0, b"\x01\xbb\0\0", 5, 33)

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
        for value in ("AmpTool.exe", "ClaudeNotes.exe", "language_server.exe", "node.exe"):
            self.assertIsNone(win.identify(value))
        self.assertEqual(win.identify(r"C:\apps\CODEX.EXE"), "Codex")
        self.assertEqual(win.identify(r"C:\apps\opencode.exe"), "OpenCode")
        self.assertIsNone(win.identify("opencode-helper.exe"))

    def test_only_local_paths(self):
        for path in (r"\\server\share\file", r"\\?\C:\file", r"\\.\pipe\test",
                     r"C:\x\..\escape", r"C:file", r"C:\dir\file:stream", "bad."):
            with self.assertRaises(ValueError):
                windowsfiles.parts(path, r"C:\data")
        self.assertEqual(windowsfiles.parts("report", r"C:\data"), ("C:\\", r"data\report"))

    @unittest.skipUnless(os.name == "nt", "requires Windows and local NTFS")
    def test_windows_native_reports(self):
        import reports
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
