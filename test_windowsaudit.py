"""Offline Windows decision fixtures, never a native traffic claim."""
from contextlib import nullcontext, redirect_stdout
import ctypes as c
import io
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

import engine
import harnesswatch as hw
import reports
import windowsaudit as audit
import windowswatch as win


IMAGE = r"\device\harddiskvolume2\CANARY\opencode.exe"
STAMP = "2026-11-05T12:31:04.123456700Z"
TICKS = audit.timestamp(STAMP)


def record(event=5156, **fields):
    values = dict(ProcessID="87654", Application=IMAGE, Direction="%%14593",
                  SourceAddress="10.0.0.22", SourcePort="37894", DestAddress="1.1.1.1",
                  DestPort="443", Protocol="6", RemoteUserID="CANARY")
    values.update(fields)
    body = "".join(f'<Data Name="{name}">{value}</Data>' for name, value in values.items())
    return (f'<Event xmlns="{audit.NS[1:-1]}"><System><Provider Name="{audit.PROVIDER}"/>'
            f'<EventID>{event}</EventID><Channel>Security</Channel>'
            f'<TimeCreated SystemTime="{STAMP}"/><Execution ProcessID="4"/></System>'
            f'<EventData>{body}</EventData></Event>')


def decision(event=5156):
    owner = Mock(return_value=("OpenCode", TICKS-1, False))
    row = audit.decode(record(event), owner)
    row["delay_ms"] = 14
    return row


class AuditTests(unittest.TestCase):
    def test_network_candidates_require_the_same_live_image(self):
        for name, app in (("Cursor.exe", "Cursor"), ("cursor-agent.exe", "Cursor"), ("grok.exe", "Grok")):
            image = IMAGE.replace("opencode.exe", name)
            owner = Mock(return_value=(app, TICKS-1, False))
            self.assertEqual(audit.decode(record(Application=image), owner)["app"], app)
            owner.assert_called_once_with(87654, TICKS, expected_image=image)
        owner = Mock()
        for name in ("agent.exe", "CursorNotes.exe", "notgrok.exe"):
            self.assertIsNone(audit.decode(record(Application=name), owner))
        owner.assert_not_called()

    def test_protocol_owner_scope_and_direction(self):
        owner = Mock(return_value=("OpenCode", TICKS-1, False))
        for args in (dict(Application="opencode-notes.exe"), dict(Direction="%%14592"),
                     dict(Protocol="1"), dict(DestAddress="::ffff:127.0.0.1")):
            self.assertIsNone(audit.decode(record(**args), owner))
        owner.assert_not_called()
        self.assertEqual(audit.timestamp("1970-01-01T00:00:00Z"), 116444736000000000)
        self.assertEqual(TICKS % 10000000, 1234567)
        row = audit.decode(record(), owner)
        owner.assert_called_once_with(87654, TICKS, expected_image=IMAGE)
        self.assertEqual((row["protocol"], row["outcome"]), ("tcp4", "permitted"))
        self.assertEqual(row["at"], "2026-11-05T12:31:04.123456Z")
        self.assertIsNone(row["local_port"])
        self.assertNotIn("CANARY", str(row))
        row = audit.decode(record(5157, Protocol="17", DestAddress="::1", ProcessID="0x50"), owner, True)
        self.assertEqual((row["protocol"], row["outcome"], row["local_port"]), ("udp6", "blocked", 37894))
        owner.assert_called_with(80, TICKS, expected_image=IMAGE)

    def test_refuse_unverified_and_malformed(self):
        for xml in (record(999), record(Direction="other"), record(ProcessID="-1"),
                    record(DestAddress="fe80::1%CANARY"), record(DestPort="70000"),
                    record().replace("Security</Channel>", "Other</Channel>"),
                    record().replace(STAMP, "CANARY"), record().replace(audit.PROVIDER, "Other"),
                    record().replace("</EventData>", '<Data Name="DestPort">9</Data></EventData>'),
                    "<!DOCTYPE a>" + record(), "CANARY", "x" * 65537):
            self.assertEqual(audit.decode(xml, Mock()), dict(kind="gap", reason="malformed"))
        for result in (("OpenCode", TICKS, False), ("Claude", TICKS-1, False), PermissionError(),
                       ProcessLookupError()):
            row = audit.decode(record(), Mock(side_effect=[result]))
            self.assertEqual(row["kind"], "gap")
            self.assertNotIn("ip", row)
        self.assertIsNone(audit.decode(record(), Mock(return_value=None)))

    def test_owner_requires_full_native_image_and_liveness(self):
        api = object.__new__(win.Tables)
        api.open, api.close, api.wait = Mock(return_value=10), Mock(), Mock(return_value=258)
        api.sid, api.user = "test", Mock(return_value="test")
        def times(handle, created, *args):
            created._obj.value = TICKS - 1
            return True
        def image(handle, native, output, length):
            self.assertEqual(native, 1)
            output.value = IMAGE.upper()
            return True
        api.times, api.image = times, image
        self.assertEqual(api.owner(87654, TICKS, expected_image=IMAGE), ("OpenCode", TICKS-1, False))
        with self.assertRaises(ProcessLookupError):
            api.owner(87654, TICKS, expected_image=IMAGE.replace("CANARY", "elsewhere"))
        api.wait.return_value = 0
        with self.assertRaises(ProcessLookupError):
            api.owner(87654, TICKS, expected_image=IMAGE)
        self.assertEqual(api.close.call_count, 3)

    def test_policy_and_subscription_are_read_only_and_future_only(self):
        api = object.__new__(audit.Audit)
        info = audit.Policy()
        info.subcategory = (audit.DWORD * 4).from_buffer_copy(audit.CONNECTION)
        def policy(guid, count, output):
            self.assertEqual(bytes(guid._obj), audit.CONNECTION)
            c.cast(output, c.POINTER(c.POINTER(audit.Policy)))[0] = c.pointer(info)
            return True
        api.policy, api.release = policy, Mock()
        for value in (0, 2, 4, 7):
            info.flags = value
            with self.assertRaises(engine.Unavailable):
                api.enabled()
        for value in (1, 3):
            info.flags = value
            self.assertEqual(api.enabled(), value == 3)
        self.assertEqual(api.release.call_count, 6)
        api.event, api.subscribe = Mock(return_value=1), Mock(return_value=2)
        api.close, api.dispose = Mock(), Mock()
        with api.future() as subscription:
            self.assertEqual(subscription, (1, 2))
        api.subscribe.assert_called_once_with(None, 1, "Security", audit.QUERY, None, None, None, 0x10001)
        api.close.assert_called_once_with(1)
        api.dispose.assert_called_once_with(2)

    def test_native_batch_releases_every_event_on_failure(self):
        api = object.__new__(audit.Audit)
        def read(handle, size, entries, wait, flags, count):
            entries[0], entries[1] = 100, 200
            count._obj.value = 2
            return True
        api.next, api.dispose = read, Mock()
        api.render = Mock(side_effect=OSError("CANARY"))
        with self.assertRaises(OSError):
            api.batch(1, False)
        self.assertEqual([args[0][0] for args in api.dispose.call_args_list], [100, 200])

    def test_feed_clock_held_owner_and_stale_event(self):
        api = Mock()
        api.future.return_value = nullcontext((1, 2))
        api.enabled.return_value = True
        api.timestamp.side_effect = [TICKS, TICKS + 30000, TICKS + 40000, TICKS + 60000]
        api.batch.side_effect = [[None, decision(), dict(decision(), ticks=TICKS-1)],
                                 [dict(decision(), ticks=TICKS+40000), dict(decision(), ticks=TICKS+50000)], []]
        with patch.object(audit, "Audit", return_value=api), \
                patch.object(audit.time, "monotonic", side_effect=[0, .01, .02, .8]):
            events = list(audit.feed(0, iter((False, True)).__next__, False))
        self.assertEqual([row["kind"] for row in events], ["ready", "decision", "gap", "decision"])
        self.assertEqual(events[1]["delay_ms"], 3)
        self.assertNotIn("ip", events[2])

    def test_stop_drains_delayed_decisions_beyond_grace(self):
        api = Mock()
        api.future.return_value = nullcontext((1, 2))
        api.enabled.return_value = True
        api.timestamp.side_effect = [TICKS, TICKS + 100, TICKS + 500, TICKS + 600]
        api.batch.side_effect = [[None] * 64, [decision(), dict(decision(), ticks=TICKS + 101)], []]
        with patch.object(audit, "Audit", return_value=api), \
                patch.object(audit.time, "monotonic", side_effect=[0, .01, .8, .82]):
            rows = list(audit.feed(0, lambda: True, False))
        self.assertEqual([row["kind"] for row in rows], ["ready", "decision"])
        self.assertEqual(api.batch.call_count, 3)

    def test_busy_audit_queue_cannot_report_clean_stop(self):
        api = Mock()
        api.future.return_value = nullcontext((1, 2))
        api.enabled.return_value = True
        api.timestamp.side_effect = [TICKS, TICKS + 1, TICKS + 10, TICKS + 20, TICKS + 20200000]
        api.batch.return_value = [None]
        with patch.object(audit, "Audit", return_value=api), \
                patch.object(audit.time, "monotonic", side_effect=[0, .01, .8, 2.02]), \
                self.assertRaisesRegex(engine.Unavailable, "drain timed out"):
            list(audit.feed(0, lambda: True, False))

    def test_time_change_mid_batch_reopens_future_only_and_rechecks_policy(self):
        for changed in (False, True):
            api = Mock()
            api.enabled.side_effect = [True, not changed, True]
            api.timestamp.side_effect = [TICKS, TICKS + 10, TICKS + 100, TICKS + 150, TICKS + 200]
            api.future.side_effect = [nullcontext((1, 2)), nullcontext((3, 4))]
            api.batch.side_effect = [[decision()], [decision(), dict(decision(), ticks=TICKS + 120)], []]
            gap = dict(reason="possible sleep or resume", sleep_change_ms=800)
            with patch.object(audit, "Audit", return_value=api), \
                    patch.object(engine, "WatchClock") as factory, \
                    patch.object(audit.time, "monotonic", side_effect=[0, .01, .02, .03, .81]):
                clock = factory.return_value
                clock.wall = 42
                clock.sample.side_effect = [None, None, gap, None, None, None, None, None]
                feed = audit.feed(0, iter([False, False, True]).__next__, False)
                if changed:
                    with self.assertRaisesRegex(engine.Unavailable, "policy changed"):
                        list(feed)
                    self.assertEqual(api.future.call_count, 1)
                else:
                    rows = list(feed)
                    self.assertEqual([x["kind"] for x in rows],
                                     ["ready", "interval", "ready", "gap", "decision"])
                    self.assertEqual(rows[3]["reason"], "event outside watch")
                    self.assertNotIn("ip", rows[1])
                    self.assertEqual([call.args[0] for call in api.batch.call_args_list], [2, 4, 4])

    def test_audit_recovery_clears_process_tokens_and_marks_failure(self):
        def interrupted():
            yield dict(kind="ready", failure=True, heartbeat=1.)
            yield decision()
            yield dict(kind="interval", reason="wall clock jump")
            yield dict(kind="ready", failure=True, heartbeat=12.)
            yield decision()
            raise engine.Unavailable("audit interrupted")
        rows = []
        def receive(kind, app, detail, **fields):
            rows.append(dict(kind=kind, **fields))
        with patch.object(audit, "feed", return_value=interrupted()), self.assertRaises(engine.Unavailable):
            audit.watch(hw.Monitor(receive), 0)
        self.assertEqual([(x["interval"], x["subject"]["process"]) for x in rows
                          if x["kind"] == "DECISION"], [(1, 1), (2, 2)])
        self.assertEqual([x["interval"] for x in rows if x["kind"] == "RECOVER"], [2])
        self.assertEqual(rows[-2]["coverage"]["collector"]["status"], "unavailable")
        self.assertEqual(rows[-1]["last_heartbeat"], 12.)

    def test_policy_revocation_fails_and_closes_subscription(self):
        api = Mock()
        api.enabled.side_effect = [True, False]
        api.timestamp.return_value = TICKS
        context = api.future.return_value = Mock()
        context.__enter__ = Mock(return_value=(1, 2))
        context.__exit__ = Mock(return_value=False)
        with patch.object(audit, "Audit", return_value=api), \
                patch.object(audit.time, "monotonic", side_effect=[0, 5]), \
                self.assertRaisesRegex(engine.Unavailable, "policy changed"):
            list(audit.feed(0, lambda: False, False))
        context.__exit__.assert_called_once()
        api.batch.assert_not_called()

    def test_verifier_matches_own_pid_only_and_refuses_native_misses(self):
        import os
        from verify_sampling import Trial, windows_decisions
        trial = Trial(1, 100, True)
        trial.targets["udp4", "127.0.0.1", 1234] = None
        trial.samples, trial.last = 2, 1
        trial.times["udp4", 42] = .001
        own = dict(decision(), protocol="udp4", ip="127.0.0.1", port=1234,
                   local_port=42, lifetime=(os.getpid(), 1))
        other = dict(own, lifetime=(os.getpid() + 1, 2))
        rows = [dict(kind="ready"), other, own, dict(own, port=5678)]
        with patch.object(audit, "feed", return_value=iter(rows)), windows_decisions(trial):
            pass
        self.assertEqual(trial.native, {("udp4", 42): 1})
        with redirect_stdout(io.StringIO()):
            self.assertEqual(trial.report(), 0)
            trial.native.clear()
            self.assertEqual(trial.report(), 1)

    def test_reader_timeout_never_returns_silent_success(self):
        import threading
        gate = threading.Event()
        def waiting():
            gate.wait(1)
            yield "late"
        with engine.buffered(waiting(), timeout=.02) as stream:
            try:
                with self.assertRaisesRegex(engine.Unavailable, "heartbeat stopped"):
                    next(stream)
            finally:
                gate.set()

    def test_no_policy_or_access_does_not_fall_back(self):
        for args in ([], ["--capabilities"]):
            cli = SimpleNamespace(platform="win32", argv=["hw", "--backend", "events", *args])
            with patch.object(hw, "sys", cli), patch("sys.argv", cli.argv), \
                    patch.object(audit, "Audit", side_effect=PermissionError("CANARY")), \
                    patch("portable.watch", side_effect=AssertionError), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(hw.main(), 1)
            self.assertIn("Permission denied", out.getvalue())
            self.assertNotIn("LIVE", out.getvalue())
            self.assertNotIn("CANARY", out.getvalue())

    def test_watch_private_report_review_and_pin(self):
        with tempfile.TemporaryDirectory() as root:
            saved = Path(root).resolve() / "report"
            pin = saved.with_name("reference")
            cli = SimpleNamespace(platform="win32", argv=["hw", "--backend", "events", "--save", str(saved)])
            items = [dict(kind="ready", failure=True), decision(), decision(), decision(5157)]
            with patch.object(hw, "sys", cli), patch("sys.argv", cli.argv), \
                    patch.object(audit, "feed", return_value=iter(items)), \
                    redirect_stdout(io.StringIO()) as out:
                self.assertEqual(hw.main(), 0)
            self.assertEqual(out.getvalue().count("DECISION"), 2)
            self.assertIn("block records 1", out.getvalue())
            rows = list(reports.read(saved))
            decisions = [r for r in rows if r["event"] == "DECISION"]
            self.assertEqual(len(decisions), 3)
            self.assertFalse(any(r["event"] in ("FIRST", "TRANSFER", "CONNECTED") for r in rows))
            self.assertEqual(decisions[0]["subject"]["process"], 1)
            self.assertNotIn("local_port", decisions[0])
            with redirect_stdout(io.StringIO()) as review:
                reports.review(saved, pin)
            self.assertIn("permitted 2 | blocked 1 | bytes and delivery unknown", review.getvalue())
            self.assertNotIn("Socket bytes", review.getvalue())
            self.assertIn("Windows audit policy | permits and blocks", review.getvalue())
            self.assertIn("Windows audit delay ms 14", review.getvalue())
            visible = review.getvalue() + out.getvalue() + saved.read_text() + pin.read_text()
            for value in ("CANARY", "87654", "37894", "10.0.0.22", str(TICKS-1)):
                self.assertNotIn(value, visible)
            for invalid in (dict(outcome="CANARY"), dict(first_sent=4), dict(direction="inbound")):
                with patch.object(reports, "read", return_value=[dict(decisions[0], **invalid)]):
                    with self.assertRaises(ValueError):
                        reports.review(saved)
