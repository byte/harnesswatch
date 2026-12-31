"""OpenSnitch export compatibility and refusal checks, without any installed firewall."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import engine
import harnesswatch
import opensnitch
import reports


class OpenSnitchTests(unittest.TestCase):
    def setUp(self):
        self.target = dict(app="OpenCode", program="/opt/tools/opencode", uid=1000, inode=11)
        self.item = dict(app="OpenCode", protocol="tcp4", ip="192.0.2.7", port=443, profile="unspecified",
                         source="sampled", parents=[], image=None, version=None, confidence="inferred",
                         component="Linux executable candidate", owner_method="sampled kernel path")

    def test_exact_conditions_and_transport_names(self):
        for proto, expected in [("tcp4", "tcp"), ("udp4", "udp"), ("tcp6", "tcp6"), ("udp6", "udp6")]:
            address = "192.0.2.7" if proto.endswith("4") else "2001:db8::7"
            terms = opensnitch.proposal(self.target, dict(self.item, protocol=proto, ip=address))
            self.assertEqual(len(terms), 5)
            self.assertEqual({t["operand"]: t["data"] for t in terms},
                             {"protocol": expected, "dest.ip": address, "dest.port": "443",
                              "user.id": "1000", "process.path": "/opt/tools/opencode"})
            self.assertTrue(all(t["sensitive"] and t["type"] == "simple" for t in terms))

    def test_unsupported_scope_does_not_broaden(self):
        for change in (dict(profile="work"), dict(parents=["Amp"]), dict(image="build"), dict(version="1"),
                       dict(app="Amp"), dict(host="example.org"), dict(purpose="updates"),
                       dict(component="shared-host"), dict(ip="0.0.0.0"), dict(ip="169.254.0.1"), dict(protocol="tcp6"),
                       dict(ip="::ffff:192.0.2.1", protocol="tcp6")):
            with self.assertRaises(ValueError):
                opensnitch.proposal(self.target, dict(self.item, **change))
        versioned = dict(self.item, app="Claude", source="events", version="1.2.3",
                         component="Claude version path candidate", owner_method="Linux version path")
        target = dict(self.target, app="Claude", program="/home/test/.local/share/claude/versions/1.2.3")
        self.assertTrue(opensnitch.supported(versioned, target))
        self.assertFalse(opensnitch.supported(dict(versioned, version="1.2.4"), target))

    def test_refuse_policy_translation_or_live_export(self):
        for platform, options in [("linux", ["--opensnitch", "program"]),
                                  ("linux", ["--review", "r", "--export-deny", "id", "out"]),
                                  ("linux", ["--review", "r", "--opensnitch", "p", "--preview-rules", "policy"]),
                                  ("darwin", ["--review", "r", "--opensnitch", "p"])]:
            with patch.object(sys, "platform", platform), patch.object(sys, "argv", ["hw", *options]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                harnesswatch.main()

    def test_disabled_private_output_and_stale_rejection(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        folder = Path(directory.name)
        path, output = folder / "watch", folder / "deny.json.disabled"
        base = dict(time="2026-12-31T12:00:00Z", source="sampled", session="example", journal="row",
                    collector=reports.COLLECTOR, capabilities="sampled-1", detail="canary")
        status = dict(app="Monitor", event="STATUS", platform="Linux", evidence_enabled=False,
                      coverage=engine.capabilities("sampled", {"tcp4"}, ready=True))
        event = dict(event="FIRST", app="OpenCode", protocol="tcp4", ip="192.0.2.7", port=443,
                     profile="unspecified", workload="work", scope="public",
                     subject=dict(component=self.item["component"], method=self.item["owner_method"],
                                  confidence="inferred"))
        rows = [dict(base, event_id=i, **row) for i, row in enumerate(
            (status, event, dict(status, journal="end", capabilities="sampled-3")), 1)]
        path.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with patch("opensnitch.sys", platform="linux"), patch.object(opensnitch, "identity", return_value=self.target), \
                contextlib.redirect_stdout(io.StringIO()) as stdout:
            args = path, self.target["program"]
            opensnitch.review(*args)
            self.assertFalse(output.exists())
            token, = [line.split()[1] for line in stdout.getvalue().splitlines() if line.startswith("Deny ")]
            for choice in (("stale", output), (token, folder / "active.json")):
                with self.assertRaises(ValueError):
                    opensnitch.review(*args, choice)
                self.assertEqual(list(folder.iterdir()), [path])
            opensnitch.review(*args, (token, output))
            data = json.loads(output.read_text())
            self.assertIs(data["enabled"], False)
            self.assertEqual((data["duration"], data["action"], data["operator"]["operand"]),
                             ("always", "deny", "list"))
            self.assertNotIn("canary", output.read_text() + stdout.getvalue())
            with self.assertRaises(FileExistsError):
                opensnitch.review(*args, (token, output))
            path.write_text("".join(json.dumps(r) + "\n" for r in rows[:-1]))
            with self.assertRaises(ValueError):
                opensnitch.review(*args)
