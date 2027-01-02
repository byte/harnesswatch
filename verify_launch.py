"""Test the launcher with a system client renamed in a temporary directory, on loopback only."""
from contextlib import ExitStack
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time


# Exercise the launched process and a separately exec'd descendant. A generic
# runtime isn't a known harness, so observation alone cannot enforce this.
DIRECT = """
import errno, os, socket, subprocess, sys
assert os.environ['GROK_TELEMETRY_ENABLED'] == '0'
for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1'),
                     (socket.AF_INET6, '::ffff:127.0.0.1')):
    for kind, action in ((socket.SOCK_STREAM, 'connect'), (socket.SOCK_DGRAM, 'connect'),
                         (socket.SOCK_DGRAM, 'sendto')):
        with socket.socket(family, kind) as s:
            s.settimeout(1)
            target = (host, int(sys.argv[1]))
            try:
                if action == 'sendto':
                    s.sendto(b'X', target)
                else:
                    s.connect(target)
            except OSError as e:
                assert e.errno in (errno.EPERM, errno.EACCES), e.errno
            else:
                sys.exit('unexpected direct access')
if len(sys.argv) == 2:
    subprocess.run([sys.executable, '-ISB', __file__, sys.argv[1], 'child'], check=True)
    sys.exit(37)
"""


def check_guard(tmp, env, launch):
    client = Path(tmp) / "grok"
    client.unlink()
    client.symlink_to(sys.executable)
    script = Path(tmp) / "direct.py"
    script.write_text(DIRECT)
    with ExitStack() as stack:
        port = 0
        receivers = []
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                receiver = stack.enter_context(socket.socket(family, kind))
                receiver.bind((host, port))
                port = receiver.getsockname()[1]
                if kind == socket.SOCK_STREAM:
                    receiver.listen()
                receivers.append(receiver)
        for options in ([], ["--allow", f"127.0.0.1:{port}"]):
            result = subprocess.run([*launch, "--mac-guard", *options, "--", "-ISB", script, str(port)],
                                    env=env, capture_output=True, timeout=25)
            assert result.returncode == 37, "guard or descendant denial check failed"
            assert not select.select(receivers, [], [], .2)[0], "direct traffic reached a receiver"
        for receiver in receivers:
            receiver.settimeout(2)
            with socket.socket(receiver.family, receiver.type) as outside:
                outside.settimeout(2)
                outside.connect(receiver.getsockname())
                outside.sendall(b'O')
                if receiver.type == socket.SOCK_STREAM:
                    with receiver.accept()[0] as conn:
                        conn.settimeout(2)
                        assert conn.recv(1) == b'O'
                else:
                    assert receiver.recv(1) == b'O'
    print("macOS: both guard modes denied TCP, UDP connect and sendto for CLI and descendant; "
          "outside controls delivered")


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    curl = (Path(os.environ["SystemRoot"]) / "System32/curl.exe" if sys.platform == "win32"
            else Path("/usr/bin/curl"))
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as allowed, socket.socket() as denied:
        shutil.copy(curl, Path(tmp) / ("grok" + curl.suffix))
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        env.update(PATH=tmp, NO_PROXY="*")
        for listener in (allowed, denied):
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(15)
        target = "127.0.0.1:%d" % allowed.getsockname()[1]
        other = "127.0.0.1:%d" % denied.getsockname()[1]
        launch = [sys.executable, "-B", Path(__file__).resolve().with_name("harnesswatch.py"), "run", "grok"]
        modes = [[], ["--mac-guard"]] if sys.platform == "darwin" else [[]]
        for guard in modes:
            command = [*launch, *guard, "--allow", target, "--", "--disable", "--silent", "--max-time", "10",
                       "--proxytunnel"]
            refused = subprocess.run([*command, f"http://{other}/"], env=env, capture_output=True, timeout=25)
            assert refused.returncode and b"1 policy denials" in refused.stderr, "missing proxy denial"
            assert not select.select([denied], [], [], .2)[0], "denied connection reached receiver"
            log = check_delivery([*command, f"http://{target}/canary"], env, allowed)
            assert b"1 tunnels opened" in log and b"possible proxy bypass" not in log
            bypass = [*command, "--noproxy", "*", f"http://{other}/canary"]
            if guard:
                direct = subprocess.run(bypass, env=env, capture_output=True, timeout=25)
                assert direct.returncode == 7 and b"0 tunnels opened" in direct.stderr
                assert not select.select([denied], [], [], .2)[0], "guard let direct client through"
            else:
                log = check_delivery(bypass, env, denied)
                assert b"0 tunnels opened" in log and b"Grok possible proxy bypass" in log
        print("Loopback: exact tunnel, denied receiver, direct bypass warning and child output passed")
        if sys.platform == "darwin":
            check_guard(tmp, env, launch)


def check_delivery(command, env, listener):
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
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
        return log


if __name__ == "__main__":
    main()
