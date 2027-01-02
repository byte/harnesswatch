import asyncio
import base64
from contextlib import redirect_stderr
import io
import os
import socket
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import harnesswatch
import privacy
import tunnel


class Launch(unittest.TestCase):
    def invoke(self, *args):
        with patch.object(sys, "argv", ["harnesswatch", "run", *args]):
            return harnesswatch.main()

    def test_launch_settings_are_child_only(self):
        def watch(monitor, *_):
            monitor.send("STATUS", "Monitor", "LIVE sampled")
            with monitor.interrupts(None) as stopping:
                while not stopping():
                    time.sleep(.01)

        log = io.StringIO()
        with patch.dict(os.environ, DISABLE_TELEMETRY="0", OTEL_EXPORTER_OTLP_ENDPOINT="private"), \
                patch("privacy.shutil.which", return_value=sys.executable), \
                patch("privacy.portable.watch", watch), patch("privacy.engine.watch", watch), redirect_stderr(log):
            for name, check in [("claude", "e['DISABLE_TELEMETRY'] == e['DISABLE_ERROR_REPORTING'] == "
                                           "e['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'] == '1'"),
                                ("grok", "e['GROK_TELEMETRY_ENABLED'] == e['GROK_EXTERNAL_OTEL'] == "
                                         "e['GROK_TELEMETRY_TRACE_UPLOAD'] == '0'"),
                                ("opencode", "'OTEL_EXPORTER_OTLP_ENDPOINT' not in e")]:
                script = f"import os, sys; e=os.environ; assert {check}; assert sys.argv[1]=='private ; *'; sys.exit(37)"
                self.assertEqual(self.invoke(name, "--", "-c", script, "private ; *"), 37)
            self.assertEqual(os.environ["DISABLE_TELEMETRY"], "0")
            self.assertEqual(os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"], "private")
        self.assertNotIn("private", log.getvalue())

    def test_preview_and_conflicts_never_launch(self):
        log = io.StringIO()
        with redirect_stderr(log), patch("privacy.subprocess.Popen") as child, \
                patch.dict(os.environ, HTTPS_PROXY="private"):
            self.assertEqual(self.invoke("codex", "--preview", "--", "private"), 0)
            self.assertIn("analytics.enabled=false", log.getvalue())
            self.assertIn('otel.metrics_exporter="none"', log.getvalue())
            for args in [("codex", "--", "--config=analytics.enabled=true"),
                         ("amp", "--allow", "example.org:443")]:
                with self.assertRaises(SystemExit):
                    self.invoke(*args)
            child.assert_not_called()
        self.assertNotIn("private", log.getvalue())

    def test_mac_guard_preview_and_missing_sandbox(self):
        log = io.StringIO()
        with redirect_stderr(log), patch("privacy.subprocess.Popen") as child:
            with patch.object(privacy, "SANDBOX", ""):
                with self.assertRaises(SystemExit):
                    self.invoke("grok", "--mac-guard", "--", "private")
                self.assertIn("no unguarded fallback", log.getvalue())
            with patch.object(sys, "platform", "darwin"), patch.object(privacy, "SANDBOX", sys.executable):
                self.assertEqual(self.invoke("grok", "--mac-guard", "--allow", "example.org:443",
                                             "--preview", "--", "private"), 0)
            child.assert_not_called()
        self.assertIn("local IPv4", log.getvalue())
        self.assertIn("Allow CONNECT to example.org port 443", log.getvalue())
        self.assertNotIn("private", log.getvalue())

    @unittest.skipUnless(sys.platform == "darwin", "macOS launch preflight")
    def test_mac_guard_refuses_unrestricted_process_and_inherited_socket(self):
        command = [sys.executable, "-ISB", "-c", privacy.GUARDED_EXEC,
                   sys.executable, "-ISB", "-c", "print('unexpected launch')"]
        with socket.socket() as sock:
            for stdin, reason in [(subprocess.DEVNULL, b"guard check failed"), (sock, b"socket-backed")]:
                result = subprocess.run(command, stdin=stdin, capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)
                self.assertEqual(result.stdout, b"")


class Tunnel(unittest.IsolatedAsyncioTestCase):
    def test_exact_authority(self):
        self.assertEqual(tunnel.endpoint("EXAMPLE.org:443"), ("example.org", 443))
        self.assertEqual(tunnel.endpoint("[0::1]:80"), ("::1", 80))
        for value in ("*:443", "a@b:443", "a:0", "b:65536", "127.1:80", "a.:443", "::1:80", "a:80\n"):
            with self.assertRaises(ValueError):
                tunnel.endpoint(value)

    async def test_unauthorized_and_denied_never_resolve(self):
        log = io.StringIO()
        with redirect_stderr(log):
            async with tunnel.proxy({("example.org", 443)}) as (url, port):
                secret = urlsplit(url).password
                auth = b"Proxy-Authorization: Basic " + base64.b64encode(b"hw:" + secret.encode()) + b"\r\n"
                with patch("socket.getaddrinfo", side_effect=AssertionError) as lookup:
                    for host, headers, status in [(b"example.org:443", b"", b"407"),
                                                  (b"example.org:443", auth * 2, b"407"),
                                                  (b"example.org:444", auth, b"403"),
                                                  (b"sub.example.org:443", auth, b"403")]:
                        reader, writer = await asyncio.open_connection("127.0.0.1", port)
                        writer.write(b"CONNECT " + host + b" HTTP/1.1\r\n" + headers + b"\r\n")
                        self.assertIn(status, await asyncio.wait_for(reader.readline(), 2))
                        writer.close()
                        await writer.wait_closed()
                    lookup.assert_not_called()
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(b"CONNECT ")  # Shutdown must also close incomplete requests.
                await asyncio.sleep(.05)
            self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")
            writer.close()
            await writer.wait_closed()
        self.assertNotIn(secret, log.getvalue())
