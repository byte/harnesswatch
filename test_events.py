import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import engine
import harnesswatch as hw
from flows import Flows


def row(token=1, at=10, tx=10, state="SynSent", initial=False, port=443, proto="TCP"):
    return dict(kind="flow", id=token, seq=token, at=at, state=state, initial=initial,
                owner=dict(app="Amp", image="known-image", version="1.0", process=21,
                           parent=19, component="cli"), local=45100, ip="1.1.1.1",
                attempts=1, established=0, proto=proto, port=port, rx=19, tx=tx)


class EventTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.m = hw.Monitor(lambda k, a, d, **fields: self.events.append((k, fields)))
        self.f = Flows(self.m)

    def kinds(self):
        return [k for k, _ in self.events]

    def test_each_short_flow_survives_peer_deduplication(self):
        for token in (1, 2):
            self.f.accept(row(token))
            self.f.accept(row(token, state="Established", tx=12))
            self.f.accept(dict(kind="end", at=11, id=token))
        self.assertEqual(self.kinds().count("PEER"), 1)
        for k in ("FIRST", "ATTEMPT", "CONNECTED", "END"):
            self.assertEqual(self.kinds().count(k), 2)
        self.assertEqual(self.m.traffic["Amp"], 4)
        self.assertFalse(self.m.sockets)
        self.assertFalse(self.m.recent)

    def test_startup_placeholders_do_not_count_as_traffic(self):
        self.f.accept(row(tx=0, state="Established", initial=True))
        self.f.accept(row(tx=900, state="Established", initial=True))
        self.f.accept(dict(kind="pulse", at=11, dropped=0))
        self.f.accept(row(tx=903, state="Established", at=12))
        self.assertEqual(self.m.traffic["Amp"], 3)
        self.assertEqual(self.m.initial["Amp"], 900)
        self.assertNotIn("ATTEMPT", self.kinds())
        self.assertEqual(self.kinds().count("FIRST"), 1)

    def test_unresolved_udp_loss_and_idle_expiration(self):
        self.f.accept(row(port=0, proto="UDP", state=""))
        self.assertIn("UNKNOWN", self.kinds())
        self.assertFalse(self.m.seen)
        self.f.accept(dict(kind="pulse", at=71, dropped=2))
        self.assertFalse(self.f.active)
        self.assertEqual(self.m.losses["native pipe drops"], 2)

    def test_exited_process_is_visible_but_cannot_enter_baseline(self):
        self.f.accept(dict(kind="unverified", id=88, at=40, seq=1, hint="Amp", proto="TCP"))
        self.assertIn("UNVERIFIED", self.kinds())
        self.assertEqual(self.events[-1][1]["subject"]["confidence"], "name-only")
        self.assertNotIn("ip", self.events[-1][1])
        self.assertFalse(self.m.seen)
        self.assertFalse(self.m.traffic)

    def test_exec_replaces_the_owner_token(self):
        first = row()["owner"]
        one = self.f.subject(first)
        two = self.f.subject(dict(first, image="another-image"))
        self.assertNotEqual(one["process"], two["process"])

    def test_local_filter_and_counter_reset(self):
        e = row()
        e["ip"] = "::ffff:127.0.0.1"
        self.f.accept(e)
        self.assertFalse(self.m.seen)
        self.f.include_local = True
        self.f.accept(e)
        self.f.accept(dict(e, tx=1))
        self.assertEqual(self.m.traffic["Amp"], 0)
        self.assertEqual(self.m.initial["Amp"], 11)

    def test_native_required_does_not_silently_sample(self):
        with patch("engine.helper", side_effect=engine.Unavailable("test unavailable")), \
                patch("sys.argv", ["hw", "--network-only", "--backend", "events"]), \
                patch("harnesswatch.live") as sampled, redirect_stdout(io.StringIO()):
            self.assertEqual(hw.main(), 1)
            sampled.assert_not_called()

    def test_auto_discloses_sampled_fallback(self):
        out = io.StringIO()
        with patch("engine.helper", side_effect=engine.Unavailable("test unavailable")), \
                patch("sys.argv", ["hw", "--network-only"]), \
                patch("harnesswatch.live") as sampled, redirect_stdout(out):
            self.assertEqual(hw.main(), 0)
            sampled.assert_called_once()
            self.assertIn("Falling back", out.getvalue())
