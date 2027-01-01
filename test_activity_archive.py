from dataclasses import replace
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import activity
import activity_archive as disk


def sample(second=100, app="Claude", sent=5):
    peer = (app, "127.0.0.1", 52111, "tcp4")
    return activity.Bucket(second, app, peer, "private annotation", "1.0", sent, None, 1, None,
                           (7, 6), False, "sampled", 1234)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "activity.hwa"
        clock = patch("activity_archive.time.time", return_value=200)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def open(self, create=False):
        f = disk.Archive(self.path, create=create)
        self.addCleanup(lambda: f.close() if not f.file.closed else None)
        return f

    def test_network_candidates_append_without_renumbering_v1_slots(self):
        apps = ("Claude", "Codex", "Amp", "Antigravity", "OpenCode", "Cursor", "Grok")
        for index, app in enumerate(apps, 1):
            raw = disk.encode(1, sample(app=app))
            self.assertEqual(disk.DATA.unpack_from(raw)[4], index)
            self.assertEqual(disk.decode(raw)[1].app, app)

    def test_private_creation_reopen_and_controlled_fields(self):
        file = self.open(True)
        with self.assertRaises(OSError):
            self.open(True)
        with self.assertRaises(OSError):
            self.open()
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        version = "title canary"
        rows = [sample(), replace(sample(), version=version, peer=("Claude", "::1", 443, "tcp6")),
                replace(sample(), sent=None, peer=("Claude", "2001:db8::1", 53, "udp6"), blocks=1)]
        file.append(rows)
        self.assertEqual(file.size(), 4*disk.SLOT)
        file.close()
        raw = self.path.read_bytes()
        self.assertNotIn(version.encode(), raw)
        self.assertNotIn(b"private annotation", raw)
        result = self.open()
        self.assertEqual(list(result.rows()), [replace(row, service=None, version=None if row.version == version
                                                      else row.version) for row in rows])
        self.assertEqual(list(result.rows(app="Amp")), [])
        self.assertEqual(list(result.rows(since=101)), [])

    def test_wrap_selective_clear_rotation_and_no_stale_reappearance(self):
        with patch.object(disk, "CAPACITY", 3):
            file = self.open(True)
            file.append([sample(100+i, app="Claude" if i % 2 else "Amp", sent=i) for i in range(5)])
            self.assertEqual(file.rotated, 2)
            self.assertEqual(file.size(), 4 * disk.SLOT)
            file.close()
            file = self.open()
            self.assertEqual([r.sent for r in file.rows()], [2, 3, 4])
            file.clear("Amp")
            file.close()
            file = self.open()
            self.assertEqual([r.sent for r in file.rows()], [3])
            file.append([sample(105, sent=6)])
            self.assertEqual([r.sent for r in file.rows()], [3, 6])
            self.clock.return_value = 103 + activity.MAX_SECONDS
            file.trim()
            self.assertEqual([r.sent for r in file.rows()], [6])
            self.assertEqual(file.rotated, 1)
            file.clear(None)
            self.assertEqual(file.size(), disk.SLOT)
            self.assertEqual(file.used, 0)
            file.close()
            self.assertEqual(self.path.read_bytes(), disk.HEADER)

    def test_exact_capacity_and_invalid_sequence_order(self):
        self.assertEqual((disk.CAPACITY + 1) * disk.SLOT, 250 * 1024 * 1024)
        with patch.object(disk, "CAPACITY", 2):
            self.open(True).close()
            damaged = disk.HEADER + disk.encode(1, sample()) + disk.encode(4, sample())
            self.path.write_bytes(damaged)
            with self.assertRaises(ValueError):
                self.open()
            self.assertEqual(self.path.read_bytes(), damaged)

    def test_small_clock_steps_preserve_bytes_and_reopen_in_order(self):
        f = self.open(True)
        f.append([sample(200)])
        self.clock.return_value = 198
        earlier = sample(198, sent=7)
        f.append([earlier])
        self.assertEqual(earlier.second, 198)
        f.close()
        self.clock.return_value = 195
        f = self.open()
        self.assertEqual([r.second for r in f.rows()], [200, 200])
        end, _, top = f.graph(None, 1, 1)
        self.assertEqual((end, sum(top.values())), (200, 12))
        self.clock.return_value = 201
        f.append([sample(201)])
        self.assertEqual(f.latest, 201)

    def test_large_clock_step_is_actionable_and_preserves_file(self):
        f = self.open(True)
        f.append([sample(200)])
        f.close()  # Windows holds the activity file exclusively while open.
        before = self.path.read_bytes()
        f = self.open()
        self.clock.return_value = 194
        with self.assertRaisesRegex(disk.ClockError, "Check the clock"):
            f.append([sample(194)])
        f.close()
        with self.assertRaises(disk.ClockError):
            self.open()
        self.assertEqual(self.path.read_bytes(), before)
        self.clock.return_value = 200
        self.assertEqual(self.open().latest, 200)

    def test_reopen_expires_old_rows_even_if_idle(self):
        f = self.open(True)
        f.append([sample()])
        f.close()
        self.clock.return_value = 100 + activity.MAX_SECONDS
        f = self.open()
        self.assertEqual(f.rotated, 1)
        self.assertEqual(f.size(), len(disk.HEADER))
        self.assertFalse(list(f.rows()))

    def test_gap_and_partial_data_stay_out_of_saved_totals(self):
        file = self.open(True)
        gap = activity.Bucket(100, None, (), None, None, None, None, 0, 0, (), True, "sampled", 1234)
        file.append([sample(), gap, replace(sample(101), partial=True), sample(102)])
        _, (_, _, cells), top = file.graph(None, 2, 1)
        self.assertEqual(cells[0]["sent"], 5)
        self.assertEqual(cells[0]["flows"], 3)
        self.assertTrue(cells[0]["partial"])
        self.assertEqual(top, {"127.0.0.1:52111": 5})
        file.clear("Claude")
        self.assertEqual(list(file.rows()), [gap])
        self.assertFalse(file.graph(None, 2, 1)[2])

    def test_reject_foreign_corrupt_files_without_mutation(self):
        valid = disk.encode(1, sample())
        invalid = (b"private report", disk.HEADER + b"x", disk.HEADER + valid[:-1] + bytes([valid[-1] ^ 1]),
                   disk.HEADER + disk.encode(2, sample()), disk.HEADER + disk.encode(1, sample(300)),
                   disk.HEADER + valid + disk.encode(2, sample(99)))
        for raw in invalid:
            with self.subTest(size=len(raw)):
                if not self.path.exists():
                    self.open(True).close()
                self.path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    self.open()
                self.assertEqual(self.path.read_bytes(), raw)
        for row in (replace(sample(), flows=-1), replace(sample(), recent=(1, 1)),
                    replace(sample(), peer=("Claude", "127.0.0.1", 80, "udp4")),
                    replace(sample(), peer=("Claude", "::1%canary", 80, "tcp6"))):
            with self.assertRaises(ValueError):
                disk.encode(1, row)

    @unittest.skipUnless(os.name == "posix", "POSIX link and mode tests")
    def test_permissions_replacement_and_links(self):
        file = self.open(True)
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            list(file.rows())
        with self.assertRaises(PermissionError):
            file.graph(None, 15, 100)
        with self.assertRaises(PermissionError):
            file.clear(None)
        with self.assertRaises(PermissionError):
            file.append([sample()])
        file.close()
        with self.assertRaises(PermissionError):
            self.open()
        self.path.chmod(0o600)
        alias = self.path.with_name("alias")
        alias.symlink_to(self.path)
        with self.assertRaises(PermissionError):
            disk.Archive(alias)
        redirected = self.path.with_name("parent")
        redirected.symlink_to(self.path.parent)
        with self.assertRaises(OSError):
            disk.Archive(redirected / self.path.name)
        os.link(self.path, self.path.with_name("other"))
        with self.assertRaises(PermissionError):
            self.open()
        self.assertEqual(self.path.read_bytes(), disk.HEADER)
