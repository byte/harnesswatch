"""Linux-only test of a disabled private proposal from a real sampled watch."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

import harnesswatch
import reports


CLIENT = """
import socket, sys
connections = []
for _ in range(20):
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=3)
    s.sendall(b"H")
    connections.append(s)
sys.stdin.read(1)
"""


def verify(folder):
    program = folder / "opencode"
    journal = folder / "journal"
    output = folder / "proposal.json.disabled"
    shutil.copyfile(sys.executable, program)
    program.chmod(0o700)
    cli = [sys.executable, "-B", harnesswatch.__file__]
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen(32)
        listener.settimeout(5)
        client = stack.enter_context(subprocess.Popen([program, "-IB", "-c", CLIENT, str(port)],
                                                     stdin=subprocess.PIPE))
        stack.callback(client.stdin.close)
        for _ in range(20):
            conn = stack.enter_context(listener.accept()[0])
            conn.settimeout(3)
            assert conn.recv(1) == b"H"
        subprocess.run([*cli, "--network-only", "--backend", "sampled", "--include-local",
                        "--seconds", "2", "--save", journal], capture_output=True, check=True, timeout=15)
        assert sum(r["event"] == "FIRST" and r["app"] == "OpenCode" and r["port"] == port
                   for r in reports.read(journal)) == 20
    args = [*cli, "--review", journal, "--opensnitch", program]
    preview = subprocess.run(args, check=True, capture_output=True, text=True, timeout=10)
    token, = [line.split()[1] for line in preview.stdout.splitlines()
              if line.startswith("Deny ") and f"OpenCode tcp4 127.0.0.1 port {port} |" in line]
    assert not output.exists()
    save = [*args, "--export-deny", token, output]
    subprocess.run(save, check=True, capture_output=True, timeout=10)
    before = output.read_bytes()
    rule = json.loads(before)
    assert rule["enabled"] is False and rule["action"] == "deny" and output.stat().st_mode & 0o777 == 0o600
    terms = rule["operator"]["list"]
    assert len(terms) == 5 and all(t["sensitive"] and t["type"] == "simple" for t in terms)
    assert {t["operand"]: t["data"] for t in terms} == {
        "user.id": str(os.getuid()), "process.path": str(program), "protocol": "tcp",
        "dest.ip": "127.0.0.1", "dest.port": str(port)}
    assert subprocess.run(save, capture_output=True, timeout=10).returncode != 0
    assert output.read_bytes() == before
    program.chmod(0o500)
    stale = folder / "stale.json.disabled"
    assert subprocess.run([*save[:-1], stale], capture_output=True, timeout=10).returncode != 0
    assert not stale.exists()
    print("20 held TCP sends, 20 observations, private disabled proposal, collision and stale ID checks passed")
    return output, program, port


if __name__ == "__main__":
    if sys.platform != "linux" or not os.getuid():
        raise SystemExit("Run as a regular Linux user")
    with tempfile.TemporaryDirectory() as folder:
        verify(Path(folder))
