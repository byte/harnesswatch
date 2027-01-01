"""Synthetic Amp records with identifiers and transcript canaries."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import dashboard
import harnesswatch as hw
import logsignals
import reports
import services


STAMP = "2027-01-01T00:00:00.123Z"
ID = "00000000-0000-0000-0000-000000000001"
BASE = {"@timestamp": STAMP, "pid": 42, "level": "INFO", "threadId": "T-" + ID,
        "message": "[thread-client] JSON-RPC request sent", "direction": "send",
        "rpcRequestId": "PRIVATE", "logger": ""}
CONTEXT = dict(BASE, type="executor_bootstrap", ok=True, executorType="local-client",
               hasEnvironment=True, skillCount=12, toolCount=6, mcpServerCount=1,
               guidanceFileCount=0, private="CANARY")
TEXT = dict(BASE, type="client_append_user_msg", messageId="M-" + "X"*22, blockCount=1,
            blockTypes=["text"], agentMode="CANARY", content="CANARY")
SIZE = {"@timestamp": STAMP, "pid": 42, "level": "INFO", "threadId": "T-" + ID,
        "message": "Executor bootstrap completed (single-frame)", "logger": "executor",
        "executorType": "local-client", "bootstrapId": ID, "serializedBytes": 123456}


def lines(*records):
    return b"".join(json.dumps(row).encode() + b"\n" for row in records)


class AmpTests(unittest.TestCase):
    def test_only_exact_sends_and_local_serialization(self):
        rejected = [
            dict(CONTEXT, direction="receive"), dict(CONTEXT, logger="other"),
            dict(CONTEXT, message="[thread-client] JSON-RPC request completed"),
            dict(CONTEXT, ok=False), dict(CONTEXT, hasEnvironment=False),
            dict(CONTEXT, executorType="remote"), dict(CONTEXT, type="other"),
            dict(TEXT, messageId="CANARY"), dict(TEXT, blockCount=True),
            dict(TEXT, blockTypes=["image"]), dict(TEXT, threadId="CANARY"),
            dict(TEXT, level="DEBUG"), dict(TEXT, rpcRequestId=None),
            dict(SIZE, logger="other"), dict(SIZE, direction="send"),
            dict(SIZE, bootstrapId="CANARY"), dict(SIZE, message="not " + SIZE["message"]),
            {"message": "transcript", "data": CONTEXT}, {"message": TEXT}]
        data = lines(*rejected) + b"transcript " + lines(CONTEXT)
        self.assertEqual(logsignals.signals("Amp", data, 0, len(data)), ({}, 0))

    def test_malformed_and_ambiguous_candidates(self):
        data = lines(dict(CONTEXT, skillCount="CANARY"), dict(CONTEXT, toolCount=False),
                     dict(CONTEXT, mcpServerCount=-1), dict(SIZE, serializedBytes=2**32),
                     dict(TEXT, **{"@timestamp": "2027-02-30T01:02:03.000Z"}))
        data += lines(TEXT).replace(b'{"@timestamp"', b'{"direction":"receive","@timestamp"')
        data += lines(CONTEXT).replace(b"CANARY", b"Z" * logsignals.RECORD_LIMIT)
        data += lines(TEXT, {"message": "Failed to send telemetry"})
        self.assertEqual(logsignals.signals("Amp", data, 0, len(data)), ({"amp-text": 1, "": 1}, 7))

    def test_live_boundary_ranges_dashboard_report_and_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            log = root / ".cache/amp/logs/cli.log"
            log.parent.mkdir(parents=True)
            log.write_bytes(lines(CONTEXT) + lines(TEXT)[:-1])
            rows = []
            base = dict(time=STAMP, schema=1, app="Amp", source="events", session="local")
            session = dashboard.Session()

            def send(kind, app, detail, **fields):
                if app == "Amp":
                    row = dict(base, event=kind, detail=detail, **fields)
                    rows.append(row)
                    session.record(row, notes=services.describe({}, app, signal=row["signal"]))

            reader = hw.Evidence(root, send)
            self.addCleanup(reader.close)
            reader.logs()
            self.assertEqual(len(rows), 1)
            self.assertFalse(session.snapshot()["alerts"])
            later = {"@timestamp": "2027-01-01T00:00:01.123Z"}
            with log.open("ab") as f:
                f.write(b"\n" + lines(SIZE, dict(SIZE, serializedBytes=123123, **later),
                                     CONTEXT, dict(CONTEXT, skillCount=17, **later)))
            reader.logs()
            reader.logs()
            reader.close()
            self.assertEqual([(r["event"], r["signal"], r["entries"]) for r in rows], [
                ("HISTORY", "amp-context", 1), ("LOG", "amp-text", 1), ("LOG", "amp-size", 2),
                ("LOG", "amp-context", 2)])
            self.assertEqual(rows[2]["earliest_record"], STAMP)
            self.assertEqual(rows[2]["latest_record"], later["@timestamp"])
            view = session.snapshot()
            self.assertEqual(len(view["alerts"]), 3)
            self.assertFalse(view["peers"])
            details = " ".join(" ".join(dashboard.evidence_text(s)) for s in view["signals"])
            for label in ("12–17 skills", "6 tools", "123,123–123,456 serialized bytes",
                          "local size only", "one text block", "delivery unknown"):
                self.assertIn(label, details)
                self.assertIn(label, str(rows))
            self.assertIn("inference", " ".join(services.describe({}, "Amp", signal="amp-text")))
            self.assertNotRegex(str(rows) + details + str(view["alerts"]), "PRIVATE|CANARY|M-XXX|" + ID)

            report, pin, share = (root / name for name in ("report", "pin", "counts"))
            first = dict(base, event="FIRST", protocol="tcp4", ip="192.0.2.1", port=443)
            report.write_bytes(lines(first, dict(base, event="STATUS", evidence_enabled=True),
                                     *(dict(row, detail="CANARY") for row in rows)))
            with contextlib.redirect_stdout(io.StringIO()) as output:
                reports.review(report, pin=pin)
                reports.review(report, share=share)
            self.assertIn("Diagnostic timestamps", output.getvalue())
            self.assertIn("123,123–123,456 serialized bytes", output.getvalue())
            self.assertNotIn("CANARY", output.getvalue())
            for signal in ("amp-context", "amp-text", "amp-size"):
                self.assertIn(signal, pin.read_text())
                self.assertNotIn(signal, share.read_text())
                with self.assertRaises(ValueError):
                    reports.valid_signal("OpenCode", signal)
            self.assertNotRegex(pin.read_text() + share.read_text(), "123456|skillCount|CANARY|PRIVATE")

    def test_review_rejects_injected_or_invalid_metrics(self):
        for bad in (None, {}, {"other": [1, 2]}, {"serializedBytes": [1, 2], "path": "CANARY"},
                    *({"serializedBytes": item} for item in ([1], [1, "CANARY"], [0, 1], [2, 1],
                                                           [True, 1], [1, 2**32]))):
            with self.assertRaises(ValueError):
                reports.signal_summary({"signal": "amp-size", "amp_metrics": bad})
        with self.assertRaises(ValueError):
            reports.signal_summary({"signal": "amp-text", "amp_metrics": {"private": 1}})
