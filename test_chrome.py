"""Opt-in browser evidence must stay separate from desktop and network attribution."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import diagnostics
import harnesswatch as hw
import reports
from test_harnesswatch import pixel


def chrome_pixel(extra=b"", partition=b"https://claude.ai https://claude.ai ", page=b"claude.ai"):
    raw = pixel(extra=extra)
    size = int.from_bytes(raw[12:16], "little")
    key = raw[24:24+size].replace(b"claude.ai", page)
    if partition:
        key = key[:4] + b"_dk_" + partition + key[4:]
    return raw[:12] + len(key).to_bytes(4, "little") + raw[16:24] + key + raw[24+size:]


class ChromeEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.folder = self.home / "Library/Caches/Google/Chrome/Default/Cache/Cache_Data"
        self.folder.mkdir(parents=True)
        self.events = []

    def reader(self, enabled=True):
        reader = hw.Evidence(self.home, lambda *a, **kw: self.events.append((a, kw)),
                             reveal=True, detailed=True, chrome_default=enabled)
        self.addCleanup(reader.close)
        return reader

    def test_default_does_not_open_chrome(self):
        reader = self.reader(False)
        (self.folder / "a_0").write_bytes(chrome_pixel())
        with patch.object(reader, "chrome_pixels", side_effect=AssertionError):
            reader.poll()
        self.assertEqual(set(reader.health.snapshot()), set(diagnostics.BASE))
        self.assertNotIn("Chrome", str(self.events))

    def test_exact_partition_and_page_with_mandatory_redaction(self):
        for partition in (b"", b"https://claude.ai ", b"https://claude.ai https://claude.ai "):
            raw = chrome_pixel(b"&t=PRIVATE%0ACANARY", partition)
            result = hw.sift(io.BytesIO(raw), reveal=True, detailed=True, browser=True)
            self.assertEqual(result[0], "HTTP 200 + pixel + Sift certificate")
            self.assertEqual(result[-1].title_state, "sensitive")
            self.assertIsNone(result[3])
            self.assertNotRegex(str(result), "PRIVATE|SECRET|CANARY")
        for raw in (chrome_pixel(page=b"claude.ai.evil"), chrome_pixel(page=b"claude.ai@evil"),
                    chrome_pixel(partition=b"https://elsewhere.invalid https://claude.ai "),
                    chrome_pixel(extra=b"&u=https://claude.ai"),
                    chrome_pixel().replace(b"s-cdn.anthropic.com", b"x-cdn.anthropic.com"),
                    chrome_pixel().replace(b"images/", b"images?")):
            self.assertIsNone(hw.sift(io.BytesIO(raw), browser=True))

    def test_unrelated_key_does_not_read_response(self):
        stream = io.BytesIO(chrome_pixel(extra=b"&private=" + b"x" * 1000,
                                        partition=b"https://other.invalid "))
        self.assertIsNone(hw.sift(stream, browser=True))
        self.assertLessEqual(stream.tell(), 24 + 88)

    def test_sibling_profiles_and_linked_directories_are_out_of_scope(self):
        other = self.folder.parents[2] / "Profile 1/Cache/Cache_Data"
        other.mkdir(parents=True)
        (other / "test_0").write_bytes(chrome_pixel())
        reader = self.reader()
        reader.chrome_pixels()
        self.assertFalse(self.events)
        self.folder.rmdir()
        self.folder.symlink_to(other)
        reader.chrome_pixels()
        self.assertEqual([a[0] for a, _ in self.events], ["GAP"])
        self.assertNotIn("Profile 1", str(self.events))

    def test_independent_cache_state_and_coverage(self):
        reader = self.reader()
        desktop = reader.claude / "Cache/Cache_Data"
        desktop.mkdir(parents=True)
        (desktop / "shared_0").write_bytes(pixel())
        (self.folder / "shared_0").write_bytes(chrome_pixel(b"&t=CANARY"))
        reader.poll()
        reader.poll()
        (self.folder / "new_0").write_bytes(chrome_pixel(b"&rf=HIDDEN"))
        reader.poll()
        rows = [(a[0], k["signal"]) for a, k in self.events if k.get("signal")]
        self.assertEqual(rows, [("HISTORY", "sift-cache"), ("HISTORY", "sift-chrome"),
                                ("CACHE", "sift-chrome")])
        self.assertNotRegex(str(self.events), "CANARY|HIDDEN|SECRET|PRIVATE")
        checks = reader.health.snapshot()
        self.assertEqual(checks["Chrome Default Claude Sift"]["state"], "checked")
        ref = {name: item["state"] for name, item in checks.items()}
        old = {name: ref[name] for name in diagnostics.BASE}
        self.assertIn("out of scope", diagnostics.changes(ref, old)[0])
        self.assertIn("OpenCode log", old)
        self.assertEqual(set(checks) - set(old), {"Chrome Default Claude Sift"})
        displayed = [line.split(" | ", 1)[0] for line in diagnostics.describe(checks)]
        self.assertCountEqual(displayed, [*old, "Chrome Default Claude Sift"])

    def test_incompatible_modes_refuse_browser_access(self):
        for flag in (["--network-only"], ["--replay", "dummy"], ["--prepare"],
                     ["--review", "dummy"], ["--capabilities"]):
            with patch.object(sys, "argv", ["hw", "--chrome-default", *flag]), \
                    contextlib.redirect_stderr(io.StringIO()), patch("harnesswatch.Evidence") as evidence:
                with self.assertRaises(SystemExit):
                    hw.main()
                evidence.assert_not_called()

    def test_chrome_and_desktop_pin_indicators_do_not_merge(self):
        from types import SimpleNamespace
        file = self.home / "report"
        pin = self.home / "pin"
        base = dict(schema=1, source="events", session="s", time="2026-01-01T00:00:00+00:00",
                    app="Claude", scope="public", profile="work", workload="test")
        rows = [dict(base, event="FIRST", ip="1.1.1.1", port=443, protocol="tcp4",
                     subject=dict(component="bundle", version="4", image="abcdef")),
                dict(base, event="STATUS", evidence_enabled=True)]
        for signal, category in (("sift-chrome", "GPU"), ("sift-cache", "canvas")):
            summary = dict(categories=[category], names=[], title_state="generic", unmapped=0, empty=0)
            rows.append(dict(base, event="HISTORY", signal=signal, status="pixel key only",
                             field_summary=summary, detail="PRIVATE"))
        file.write_text("".join(json.dumps(row) + "\n" for row in rows))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            reports.review(file, pin=pin)
        self.assertIn("Chrome Default | Sift", out.getvalue())
        self.assertNotIn("PRIVATE", pin.read_text() + out.getvalue())
        reference = next(reports.read(pin))
        self.assertEqual(reference["chrome_sift_indicators"], ["GPU", "title present"])
        self.assertEqual(reference["sift_indicators"], ["canvas", "title present"])
        comparison = reports.Comparison(SimpleNamespace(profile="work", workload="test",
            include_local=False, context=None, baseline=pin))
        newly = dict(rows[-1], signal="sift-chrome")
        self.assertTrue(comparison.annotate("events", "CACHE", "Claude", newly))
        self.assertEqual(newly["sift_added"], ["canvas"])
        self.assertNotIn("destination", newly)
