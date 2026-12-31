"""Verify numeric Claude CLI paths with disposable clients on loopback only."""
from contextlib import ExitStack
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace

import engine
import harnesswatch as hw
import linuxevents


def clients(root, stack):
    base = root / ".local/share/claude/versions"
    base.mkdir(parents=True)
    binary = base / "2.1.234"
    launcher = root / "claude"
    launcher.symlink_to(binary)
    if sys.platform == "darwin":
        from verify_display import CLIENT
        subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", binary], input=CLIENT.encode(), check=True)
        args = []
    else:
        shutil.copyfile(sys.executable, binary)
        binary.chmod(0o700)
        args = ["-Bu", "-c", """
import socket, sys
for line in sys.stdin:
    with socket.create_connection(('127.0.0.1', int(line)), timeout=3) as s:
        s.sendall(b'H')
"""]
    paths = [(launcher, "2.1.234"), (base / "3.0.0", "3.0.0")]
    for name in ("ClaudeNotes", "2.1.234.old", "2..1", "1.2.", "1.2.3.4", "nested/2.3.4"):
        paths.append((base / name, None))
    paths.append((root / ".local/share/other/versions/2.1.234", None))
    for path, version in paths:
        if path != launcher:
            path.parent.mkdir(exist_ok=True, parents=True)
            # Darwin can return one cached vnode path for every hard link.
            # Each test must supply its own independent executable inode.
            shutil.copyfile(binary, path)
            path.chmod(0o700)
        proc = stack.enter_context(subprocess.Popen([path, *args], stdin=subprocess.PIPE,
                                                    stdout=subprocess.DEVNULL))
        server = stack.enter_context(socket.socket())
        server.settimeout(3)
        server.bind(("127.0.0.1", 0))
        server.listen()
        yield server, proc, version


def main():
    if sys.platform not in ("darwin", "linux"):
        print("Requires a macOS or Linux event collector")
        return 2
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        jobs = list(clients(root, stack))
        ports = {server.getsockname()[1]: version for server, _, version in jobs}
        expected = {(p, "Claude", v) for p, v in ports.items() if v}
        seen = []
        confirmed = gaps = 0

        def event(kind, app, message, **fields):
            nonlocal confirmed, gaps
            if kind == "GAP":
                gaps += 1
            if kind == "STATUS" and message.startswith("LIVE events"):
                for server, proc, _ in jobs:
                    proc.stdin.write(f"{server.getsockname()[1]}\n".encode())
                    proc.stdin.flush()
                    conn, _ = server.accept()
                    with conn:
                        conn.settimeout(3)
                        if conn.recv(1) != b"H":
                            raise RuntimeError("receiver mismatch")
                        confirmed += 1
            if (kind in ("FIRST", "TARGET") and fields.get("ip") == "127.0.0.1"
                    and fields.get("port") in ports):
                seen.append((fields["port"], app, fields["subject"].get("version")))

        monitor = hw.Monitor(event, include_local=True)
        if sys.platform == "linux":
            linuxevents.watch(monitor, 2)
        else:
            args = SimpleNamespace(seconds=2, backend="events", include_local=True)
            engine.watch(monitor, None, args, None, None)
        print("Receiver confirmations", confirmed, "correct version matches", len(set(seen) & expected),
              "unexpected or duplicate matches", len(seen) - len(set(seen) & expected), "gaps", gaps)
        if confirmed != len(jobs) or set(seen) != expected or len(seen) != len(expected):
            return 1
        return 2 if gaps else 0


if __name__ == "__main__":
    sys.exit(main())
