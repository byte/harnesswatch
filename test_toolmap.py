"""Dedicated native tool declarations and observation-only scope."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import dashboard
from dashboard_model import Session
from flows import Flows
import harnesswatch
import policy
import toolmap


class ToolChecks(unittest.TestCase):
    def setUp(self):
        self.entry = dict(app="OpenCode", binary="demo-server", kind="mcp", alias="docs",
                          image="abcdef12-1234-1234-1234-123456789abc")

    def test_approved_map_requires_exact_identity_and_safe_fields(self):
        image = self.entry["image"]
        self.assertEqual(toolmap.checked([self.entry])["demo-server"]["image"], image.upper())
        for delta in [dict(binary=name) for name in ("python3.13", "node", "sh", "bash", "codex", "opencode",
                                                      "cursor", "cursor-agent", "grok", "agent", "agent-host", "Electron",
                                                      "cmd arg", "../relative", "x/y")] + [
                dict(image="0"*8 + "-0000-0000-0000-" + "0"*12), dict(image="*"),
                dict(image=image.replace("-", "")), dict(app="unknown"), dict(kind="other"),
                dict(args=["private"]), dict(alias="private/path"), dict(alias="bad\\nvalue")]:
            with self.assertRaises(ValueError):
                toolmap.checked([dict(self.entry, **delta)])
        for entries in ([], [self.entry]*2, [self.entry, dict(self.entry, binary="other")]):
            with self.assertRaises(ValueError):
                toolmap.checked(entries)

    def test_file_and_mode_refusals(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "tools"
            path.write_text(json.dumps([self.entry]))
            self.assertIn("demo-server", toolmap.load(path))
            for content in (" "*16385, json.dumps([self.entry]).replace("{", '{"kind":"tool",')):
                path.write_text(content)
                with self.assertRaises(ValueError):
                    toolmap.load(path)
            path.write_text(json.dumps([self.entry]))
            for platform, args in (("linux", []), ("win32", []), ("darwin", ["--backend", "sampled"]),
                                   ("darwin", ["--scan"]), ("darwin", ["--review", "watch"])):
                with patch.object(sys, "platform", platform), contextlib.redirect_stderr(io.StringIO()), \
                        patch.object(sys, "argv", ["hw", "--tool-map", str(path), *args]):
                    with self.assertRaises(SystemExit):
                        harnesswatch.main()

    def test_chain_and_rule_refusal(self):
        flow = Flows(harnesswatch.Monitor(lambda *a, **k: None))
        owner = dict(app="OpenCode", process=4, parent=3, image=self.entry["image"], component="tool",
                     tool="mcp", alias="docs", via="bridge")
        item = flow.subject(owner)
        self.assertEqual(item["component"], "MCP docs via bridge")
        self.assertEqual(item["parents"], ["OpenCode"])
        row = dict(event="FIRST", source="events", app="OpenCode", ip="127.0.0.1", port=8888,
                   protocol="tcp4", time="2026-12-31T03:00:00Z", subject=item, direction="outbound")
        session = Session()
        session.record(row)
        peer, = session.snapshot()["peers"]
        self.assertIn("OpenCode → Tool child bridge → MCP docs →", " ".join(dashboard.peer_text(peer)))
        self.assertIn("observation only", policy.Observation.from_row(row).limitation)
        for family in (False, True):
            with self.assertRaises(ValueError):
                policy.draft(peer, "work", row["ip"], "8888", "deny", family)
        child = flow.subject(dict(app="Amp", process=5, parent=4, image="other", component="cli", version="1"))
        self.assertFalse(child["parents"])
        for change in (dict(alias="private/data"), dict(via="echo secret"), dict(retired=True)):
            with self.assertRaises(ValueError):
                toolmap.component(dict(owner, **change))

    def test_tool_child_and_repeated_flows(self):
        owner = dict(app="Claude", process=9, parent=8, image=self.entry["image"], component="tool",
                     tool="tool", alias="bridge", via="")
        item = Flows(harnesswatch.Monitor(lambda *a, **k: None)).subject(owner)
        self.assertEqual(item["component"], "Tool child bridge")
        display = harnesswatch.Display(False)
        fields = dict(subject=item, ip="127.0.0.1", port=443, protocol="tcp4")
        self.assertTrue(display.show("events", "FIRST", "Claude", fields, 0))
        self.assertFalse(display.show("events", "FIRST", "Claude", fields, 1))
