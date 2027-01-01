import contextlib
from datetime import date
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import harnesswatch
import services


TODAY = date(2026, 10, 1)
ENTRY = dict(schema=1, version=2, app="OpenCode", match="suffix", host="Models.Dev.",
             service="Catalog", purpose="updates", party="third-party", confidence="low",
             rationale="Local review", reviewed="2026-09-01", expires="2027-10-01")


class ServiceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "labels"

    def write(self, *rows):
        self.path.write_text("".join(json.dumps(r) + "\n" for r in rows))

    def describe(self, host, app="OpenCode", **extra):
        dest = dict(method="local annotation", host=host, **extra)
        return services.describe(services.load(self.path, TODAY), app, dest, today=TODAY)

    def test_boundary_app_and_numeric_only(self):
        self.write(ENTRY)
        for host in ("models.dev", "Api.Models.Dev.", "one.two.models.dev"):
            self.assertIn("Catalog v2", self.describe(host)[0])
        for host in ("evilmodels.dev", "models.dev.example", "models.dev..", ".models.dev",
                     "models.dev:443", "127.0.0.1", None, "models.dev\n"):
            self.assertFalse(self.describe(host))
        self.assertFalse(self.describe("models.dev", "Amp"))
        index = services.load(self.path, TODAY)
        self.assertFalse(services.describe(index, "OpenCode", dict(host="models.dev", method="numeric socket only")))

    def test_exact_suffix_conflicts_and_stale(self):
        self.write(ENTRY, dict(ENTRY, match="exact", purpose="other", expires="2026-09-29"))
        notes = self.describe("models.dev")
        self.assertEqual(len(notes), 3)
        self.assertIn("Conflicting", notes[0])
        self.assertIn("stale", notes[1])
        self.assertEqual(len(self.describe("api.models.dev")), 1)
        self.assertIn("Conflicting", self.describe("api.models.dev", recipient="first-party")[0])

    def test_safe_evidence_only(self):
        self.write(ENTRY)
        index = services.load(self.path, TODAY)
        for signal, purpose in (("share-sync", "sync"), ("catalog-fetch-failed", "updates"),
                                ("runtime-other-provider", "inference"), ("upgrade-reported", "updates")):
            notes = services.describe(index, "OpenCode", signal=signal, today=TODAY)
            self.assertIn(purpose, notes[0])
            self.assertEqual(len(notes), 2 if signal == "catalog-fetch-failed" else 1)
        self.assertIn("telemetry", services.describe({}, "Codex", signal="statsig-post")[0])
        self.assertFalse(services.describe(index, "Claude", signal="finch-record"))
        with self.assertRaises(ValueError):
            services.describe(index, "Amp", signal="statsig-post")

    def test_streams_never_inherit_an_opencode_catalog_host(self):
        self.write(dict(ENTRY, host="opencode.ai", purpose="updates"))
        index = services.load(self.path, TODAY)
        for signal in ("stream-title", "stream-build", "catalog-fetch-failed",
                       "opencode-catalog-fetch-failed"):
            notes = services.describe(index, "OpenCode", signal=signal, today=TODAY)
            self.assertIn("inference" if signal.startswith("stream-") else "updates", notes[0])
            self.assertEqual(len(notes), 2 if signal == "opencode-catalog-fetch-failed" else 1)

    def test_invalid_entry_rejects_the_entire_file(self):
        for bad in (dict(schema=True), dict(extra=1), dict(version=3), dict(app="*"),
                    dict(service="=1"), dict(rationale="test\x1b[0m"), dict(host="*.dev"),
                    dict(host="::1"), dict(host="127.0.0.1"), dict(host="bad..example"),
                    dict(party="trusted"), dict(reviewed="2027-01-01"), dict(expires="2025-08-01"),
                    dict(confidence="verified"), dict(purpose="known malicious")):
            self.write(ENTRY, dict(ENTRY, **{"match": "exact", **bad}))
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                services.load(self.path, TODAY)
        self.write(ENTRY, dict(ENTRY, host="models.dev"))
        with self.assertRaises(ValueError):
            services.load(self.path, TODAY)
        for raw in ("", " " * 2050, json.dumps(ENTRY).replace("{", '{"schema":1,')):
            self.path.write_text(raw)
            with self.assertRaises(ValueError):
                services.load(self.path, TODAY)

    def test_preview_has_no_collector_or_persistence(self):
        self.write(dict(ENTRY, reviewed="2020-01-01"))
        out = io.StringIO()
        with patch.object(sys, "argv", ["hw", "--preview-catalog", str(self.path)]), \
                patch.object(harnesswatch, "execute") as execute, contextlib.redirect_stdout(out):
            self.assertEqual(harnesswatch.main(), 0)
            execute.assert_not_called()
        self.assertIn("Catalog v2", out.getvalue())
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.path.write_text("private canary")
        with patch.object(sys, "argv", ["hw", "--preview-catalog", str(self.path)]), \
                contextlib.redirect_stderr(out):
            self.assertEqual(harnesswatch.main(), 1)
        self.assertNotIn("canary", out.getvalue())
