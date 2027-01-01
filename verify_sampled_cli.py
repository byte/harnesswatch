"""Exercise real executable matching, capture and private review on Linux or Windows."""
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

import reports


def run():
    if sys.platform not in ("linux", "win32"):
        raise SystemExit("Requires native Linux or Windows")
    curl = (Path(os.environ["SystemRoot"]) / "System32/curl.exe" if sys.platform == "win32"
            else Path("/usr/bin/curl"))
    clients = {"claude": "Claude", "codex": "Codex", "amp": "Amp", "agy": "Antigravity",
               "opencode": "OpenCode", "amp-notes": None}
    cli = [sys.executable, "-B", Path(__file__).resolve().with_name("harnesswatch.py")]
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        report = Path(tmp) / "watch.jsonl"
        expected = {}
        server = stack.enter_context(socket.socket())
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(5)
        port = server.getsockname()[1]
        for name, app in clients.items():
            # Use the system client with no curlrc, proxy, redirects or DNS.
            image = Path(tmp) / (name + curl.suffix)
            shutil.copy(curl, image)
            proc = stack.enter_context(subprocess.Popen(
                [image, "--disable", "--noproxy", "*", "--max-time", "30", "--silent",
                 f"http://127.0.0.1:{port}/"], cwd=tmp, stdout=subprocess.DEVNULL))
            stack.callback(proc.terminate)
            conn, (_, source) = server.accept()
            stack.enter_context(conn)
            conn.settimeout(5)
            with conn.makefile("rb") as request:
                if request.read(4) != b"GET ":
                    raise RuntimeError("unexpected loopback client")
            if app:
                expected[source] = app

        # A real watch can also see unrelated local activity. Never print the
        # journal, endpoint values, review output or client paths in CI.
        subprocess.run([*cli, "--network-only", "--include-local", "--seconds", "3", "--save", report],
                       stdout=subprocess.DEVNULL, check=True, timeout=15)
        matched = [(r.get("local_port"), r["app"]) for r in reports.read(report)
                   if r["event"] == "FIRST" and r.get("ip") == "127.0.0.1" and r.get("port") == port]
        if sorted(matched) != sorted(expected.items()):
            raise RuntimeError(f"expected {len(expected)} exact client matches, got {len(matched)} rows")
        subprocess.run([*cli, "--review", report], stdout=subprocess.DEVNULL, check=True, timeout=10)
        print(f"{len(matched)} controlled names matched; unrelated client excluded; private review passed")


if __name__ == "__main__":
    run()
