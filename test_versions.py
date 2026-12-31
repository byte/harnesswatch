import contextlib
import io
import unittest

import dashboard
from dashboard_model import Session
import versions


class VersionsTests(unittest.TestCase):
    def setUp(self):
        self.index = versions.Index()
        self.cap = dict(platform="macOS", source="events", collector="verified")
        self.index.current = self.cap.copy()
        self.pin = dict(app="Amp", source="events", component="cli", owner_method="kernel-path",
                        version="1", profile="work", scope="public", workload="build", confidence="inferred")
        self.index.pin(self.pin)
        self.row = dict(event="FIRST", time="2027-01-01T00:00:00Z", app="Amp", source="events",
                        ip="192.0.2.1", protocol="tcp4", port=443, profile="work", workload="build",
                        scope="public", subject=dict(method="kernel-path", version="2", component="cli",
                                                     confidence="inferred"))

    def check(self, *changes, **kwargs):
        fields = dict(self.row, **kwargs)
        self.index.check("events", "Amp", fields, self.cap, changes)
        return fields.get("version_context")

    def test_separate_reference_scope_and_ambiguity(self):
        for field, value in (("profile", "other"), ("workload", "other"), ("scope", "local-and-public")):
            self.assertEqual(self.check(**{field: value})["state"], versions.NO_MATCH)
        self.index.pin(dict(self.pin, version="3"))
        self.assertEqual(self.check()["state"], versions.AMBIGUOUS)

    def test_unknown_and_shared_versions_never_become_transitions(self):
        for attrs in ({"version": "unknown"}, {"version": "PRIVATE-CANARY"},
                      {"method": "exit snapshot and recent CLI image"}, {"component": "shared-host"}):
            owner = dict(self.row["subject"], **attrs)
            context = self.check(subject=owner)
            self.assertNotEqual((context or {}).get("state"), versions.CHANGED)
            self.assertNotIn("CANARY", repr(context))
        self.assertIsNone(self.check(subject=dict(self.row["subject"], version="1")))

    def test_missing_platform_or_weak_reference(self):
        self.index.current["platform"] = "Linux"
        self.assertEqual(self.check()["state"], versions.NO_MATCH)
        self.index.current = self.cap.copy()
        self.index.pin(dict(self.pin, version="unknown"))
        self.assertEqual(self.check(), None)
        self.assertFalse(self.index.summary.groups)

    def test_transition_grouping_and_desktop(self):
        entry = self.check("new address", "new port", "purpose changed", "image changed")
        self.assertEqual(entry["categories"], ["destination", "service", "executable"])
        self.check("operator changed")
        self.assertEqual(len(self.index.summary.groups), 1)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.index.summary.show()
        self.assertIn("ownership 1", output.getvalue())
        self.assertIn("destination 1", output.getvalue())
        session = Session()
        session.record(dict(self.row, version_context=entry))
        snapshot = session.snapshot()
        self.assertIn("Version transition 1 → 2", dashboard.peer_text(snapshot["peers"][0]))
        self.assertEqual(snapshot["alerts"][0].reason, "Version transition 1 → 2")

    def test_label_changes_group_with_the_matching_upgrade(self):
        entry = self.check("different address for pinned host label", "purpose differs for pinned host label",
                           "operator differs for pinned host label")
        self.assertEqual(entry["categories"], ["destination", "service", "ownership"])

    def test_no_imported_transition_prose(self):
        good = self.check("host changed")
        for change in (dict(state="CANARY"), dict(current="CANARY"), dict(categories=["CANARY"]),
                       dict(previous="1\n"), dict(categories=["service"] * 10)):
            with self.assertRaises(ValueError):
                versions.describe(dict(good, **change))
