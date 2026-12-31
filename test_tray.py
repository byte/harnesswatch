import contextlib
import io
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import dashboard_model
import harnesswatch
import tray


class TrayTests(unittest.TestCase):
    def test_off_by_default_and_live_only(self):
        with patch.object(tray, "native") as native:
            launcher = tray.Launcher(None, False)
            self.assertFalse(launcher.poll("Live"))
            native.assert_not_called()
        for args in (["--review", "file"], ["--scan"], ["--replay", "recording"], ["--reveal-titles"]):
            with patch.object(sys, "argv", ["hw", "--tray", *args]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    harnesswatch.main()

    def test_failures_leave_the_window_in_charge(self):
        with patch.object(tray, "native", side_effect=OSError):
            launcher = tray.Launcher(None, True)
            self.assertTrue(launcher.unavailable)
            self.assertFalse(launcher.poll("Live"))
        icon = Mock()
        icon.poll.side_effect = [True, RuntimeError]
        with patch.object(tray, "native", return_value=icon):
            launcher = tray.Launcher(None, True)
            self.assertTrue(launcher.poll("Private canary"))
            icon.poll.assert_called_once_with("Unavailable")
            self.assertFalse(launcher.poll("Live"))
            self.assertTrue(launcher.unavailable)
            launcher.close()
            icon.close.assert_called_once()

    def test_last_healthy_does_not_follow_degraded_heartbeat(self):
        session = dashboard_model.Session()
        row = dict(event="STATUS", source="events", app="Monitor", time="2027-01-01T00:00:00Z",
                   coverage={"collector": {"status": "verified"}})
        with patch("dashboard_model.datetime") as clock:
            clock.now.return_value.strftime.side_effect = ["10:00:00", "10:00:01"]
            session.pulse()
            self.assertIsNone(session.status()["healthy_at"])
            session.record(row)
            session.record(dict(row, event="GAP", detail="unknown interval"))
            session.pulse()
        status = session.status()
        self.assertEqual(status["healthy_at"], "10:00:00")
        self.assertEqual(status["pulse_at"], "10:00:01")

    def test_no_endpoint_or_custom_text_on_panel(self):
        alert = SimpleNamespace(app="Claude", reason="canary", last="2027-01-01T00:00:00Z",
                                count=3, important=True, lines=["192.0.2.1:443"])
        text = tray.recent([alert] * 5)
        self.assertNotIn("canary", text)
        self.assertNotIn("192.0.2", text)
        self.assertEqual(text.count("Claude"), 3)
        self.assertIn("Priority", text)
