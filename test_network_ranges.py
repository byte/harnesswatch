import contextlib
from datetime import timedelta
import io
from ipaddress import ip_network
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import dashboard
import dashboard_model
import harnesswatch
import network_ranges as ranges
import reports


class NetworkTests(unittest.TestCase):
    def test_all_published_edges_and_neighbors(self):
        rows = [(ip_network(net), name) for name, prefixes in ranges.PUBLISHED.items() for net in prefixes]
        self.assertEqual(len(rows), 194)
        for net, name in rows:
            for addr in (net.network_address, net.broadcast_address):
                self.assertEqual(ranges.lookup(str(addr)), ranges.Hint(name, str(net)))
            for addr in (net.network_address - 1, net.broadcast_address + 1):
                expected = next((ranges.Hint(n, str(other)) for other, n in rows if addr in other), None)
                self.assertEqual(ranges.lookup(str(addr)), expected)

    def test_dates_mapped_addresses_and_no_resolution(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError), \
                patch("socket.gethostbyaddr", side_effect=AssertionError):
            hint = ranges.lookup("::ffff:8.8.8.8")
            self.assertEqual(hint, ranges.Hint("Google", "8.8.8.0/24"))
            self.assertEqual(ranges.lookup("2606:4700::1").provider, "Cloudflare")
            self.assertEqual(ranges.lookup("151.101.0.1").provider, "Fastly")
            for address in ("::1", "127.0.0.1", "0.0.0.0", "192.0.2.1", "2001:db8::1"):
                self.assertIsNone(ranges.lookup(address))
            self.assertIn("advisory", hint.describe(ranges.AS_OF))
            self.assertIn("stale", hint.describe(ranges.REVIEW_BY))
            self.assertIn("future dated", hint.describe(ranges.AS_OF - timedelta(days=1)))
            self.assertFalse(hint.current(ranges.REVIEW_BY))

    def test_ui_and_grouped_alert_keep_user_context_separate(self):
        session = dashboard_model.Session()
        dest = dict(operator="Independent label", method="local annotation")
        row = dict(app="OpenCode", source="events", event="FIRST", ip="104.16.0.12",
                   time="2026-12-31T00:00:00Z", port=443, flow=1, protocol="tcp4", destination=dest)
        session.record(row, changed=True)
        data = session.snapshot(True)
        for peer in [*data["peers"], *data["groups"].values()]:
            detail = " ".join(dashboard.peer_text(peer))
            self.assertIn("Cloudflare published", detail)
            self.assertIn("Operator   Independent label", detail)
            self.assertIn("Recipient   Unknown", detail)
        alert, = data["alerts"]
        self.assertIn("recipient unverified", " ".join(alert.lines))
        self.assertEqual(dest, dict(operator="Independent label", method="local annotation"))
        self.assertNotIn("Cloudflare", repr(session.preview_snapshot()))

    def test_replay_review_and_private_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, journal, pin, share = (Path(tmp)/name for name in ("input", "output", "pin", "counts"))
            src.write_text(json.dumps(["2026-12-31T12:00:00", "amp.777", "tcp4",
                                       "50112", "151.101.0.3", "443", 2, 3]) + "\n")
            with contextlib.redirect_stdout(io.StringIO()) as out, patch.object(
                    sys, "argv", ["hw", "--replay", str(src), "--save", str(journal)]):
                self.assertEqual(harnesswatch.main(), 0)
            self.assertIn("Fastly published", out.getvalue())
            self.assertNotIn("Fastly", journal.read_text())
            src.write_text(json.dumps(dict(schema=1, session="a", app="Amp", event="FIRST",
                                           source="events", time="2026-12-31T12:00:00Z", ip="151.101.0.3",
                                           port=443, protocol="tcp4", flow=1)) + "\n")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                reports.review(src, pin=pin)
            self.assertIn("At review only | Network hint · Fastly", out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as aggregate:
                reports.review(src, share=share)
            self.assertNotIn("Fastly", pin.read_text() + share.read_text() + aggregate.getvalue())
            self.assertNotIn("151.101.", share.read_text() + aggregate.getvalue())
