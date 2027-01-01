"""Test the launcher with a system client renamed in a temporary directory, on loopback only."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def main():
    curl = (Path(os.environ["SystemRoot"]) / "System32/curl.exe" if sys.platform == "win32"
            else Path("/usr/bin/curl"))
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as allowed, socket.socket() as denied:
        shutil.copy(curl, Path(tmp) / ("grok" + curl.suffix))
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        env.update(PATH=tmp + os.pathsep + env["PATH"], NO_PROXY="*")
        for listener in (allowed, denied):
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(15)
        target = "127.0.0.1:%d" % allowed.getsockname()[1]
        other = "127.0.0.1:%d" % denied.getsockname()[1]
        command = [sys.executable, "-B", Path(__file__).resolve().with_name("harnesswatch.py"),
                   "run", "grok", "--allow", target, "--", "--disable", "--silent", "--max-time", "10",
                   "--proxytunnel"]
        refused = subprocess.run([*command, f"http://{other}/"], env=env, capture_output=True, timeout=25)
        assert refused.returncode and b"1 policy denials" in refused.stderr, "missing proxy denial"
        denied.settimeout(0.2)
        try:
            denied.accept()[0].close()
            raise AssertionError("denied connection reached receiver")
        except socket.timeout:
            pass
        denied.settimeout(15)
        for listener, address, extra in ((allowed, target, []), (denied, other, ["--noproxy", "*"])):
            with subprocess.Popen([*command, *extra, f"http://{address}/canary"], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                with listener.accept()[0] as receiver:
                    receiver.settimeout(5)
                    request = b""
                    while not request.endswith(b"\r\n\r\n"):
                        chunk = receiver.recv(4096)
                        assert chunk and len(request) < 16384
                        request += chunk
                    assert request.startswith(b"GET /canary ") and b"proxy-authorization" not in request.lower()
                    time.sleep(2)  # Span a portable collector sweep.
                    receiver.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                out, log = proc.communicate(timeout=10)
                assert not proc.returncode and out == b"OK" and b"canary" not in log and b"hw:" not in log
                assert b"No matching socket" not in log, "collector missed controlled client"
                if extra:
                    assert b"0 tunnels opened" in log and b"Grok possible proxy bypass" in log
                else:
                    assert b"1 tunnels opened" in log and b"possible proxy bypass" not in log
        print("Loopback: exact tunnel, denied receiver, direct bypass warning and child output passed")


if __name__ == "__main__":
    main()
