"""Mac event integration with disposable native processes and real TCP sockets."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import struct
import subprocess
from uuid import UUID
import sys
import tempfile
import threading

import dashboard
from dashboard_model import Session
import harnesswatch
import reports
from verify_display import CLIENT


RUNNER = r"""
#include <unistd.h>
#include <sys/wait.h>
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    pid_t child = fork();
    if (!child) {
        execv(argv[1], argv + 1);
        _exit(2);
    }
    int status;
    if (child < 0 || waitpid(child, &status, 0) < 0) return 3;
    return status != 0;
}
"""


def build(path, source):
    subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", path], input=source.encode(),
                   capture_output=True, check=True, timeout=30)
    # The test compiles only thin 64-bit Mach-O clients for this machine.
    data = path.read_bytes()
    assert struct.unpack_from("<I", data)[0] == 0xfeedfacf
    offset = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        command, size = struct.unpack_from("<II", data, offset)
        if command == 0x1b:  # LC_UUID
            return str(UUID(bytes=data[offset+8:offset+24]))
        offset += size
    raise AssertionError("missing test image ID")


def verify(folder, desktop=False):
    root, wrong, runner, server, changed = [folder / s for s in (
        "opencode", "amp", "canary-runner", "canary-service", "canary-other")]
    build(root, RUNNER)
    build(wrong, RUNNER)
    tool_id = build(runner, RUNNER)
    server_id = build(server, CLIENT)
    build(changed, CLIENT.replace('"H"', '"A"'))
    entries = [dict(app="OpenCode", kind=kind, binary=file.name, image=image, alias=label)
               for kind, file, image, label in (("tool", runner, tool_id, "bridge"),
                                               ("mcp", server, server_id, "docs"),
                                               ("mcp", changed, server_id, "changed"))]
    config, journal = folder / "tools", folder / "run"
    config.write_text(json.dumps(entries))
    if desktop:
        from verify_dashboard import exercise
        return exercise(root, tools=config)
    cases = [([root, server], 100, "MCP docs"), ([root, runner, server], 100, "MCP docs via bridge"),
             ([wrong, server], 10, None), ([server], 10, None), ([root, changed], 10, None)]
    cmd = [sys.executable, "-B", harnesswatch.__file__, "--seconds", "4", "--network-only",
           "--include-local", "--tool-map", config, "--save", journal]
    with ExitStack() as stack:
        receivers = []
        for _ in cases:
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            sock.listen(128)
            sock.settimeout(3)
            receivers.append(sock)
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as watch:
            assert any(b" LIVE events |" in line for line in watch.stdout)
            output = []
            reader = threading.Thread(target=lambda: output.extend(watch.stdout))
            reader.start()
            try:
                for sock, (chain, count, _) in zip(receivers, cases):
                    client = stack.enter_context(subprocess.Popen(chain, stdin=subprocess.PIPE, stdout=subprocess.PIPE))
                    client.stdin.write((str(sock.getsockname()[1]) + "\n").encode() * count)
                    client.stdin.flush()
                    for _ in range(count):
                        with sock.accept()[0] as conn:
                            conn.settimeout(2)
                            assert conn.recv(1) == (b"A" if chain[-1] == changed else b"H")
                    assert client.stdout.read(count) == b"S"*count
                assert watch.wait(timeout=12) == 0
            finally:
                if watch.poll() is None:
                    watch.terminate()
                reader.join(5)
        rows = list(reports.read(journal))
        print("Coverage gap notices", sum(r["event"] == "GAP" for r in rows))
        assert b"canary-" not in journal.read_bytes() + b"".join(output)
        for sock, (_, count, component) in zip(receivers, cases):
            port = sock.getsockname()[1]
            found = [r for r in rows if r["event"] == "FIRST" and r["ip"] == "127.0.0.1" and r["port"] == port]
            print(component or "Excluded", len(found), "observed of", count, "delivered")
            assert len(found) == (count if component else 0)
            if not component:
                continue
            session = Session()
            for row in found:
                owner = row["subject"]
                assert row["app"] == "OpenCode" and owner["role"] == "tool"
                assert owner["component"] == component and owner["parents"] == ["OpenCode"]
                assert owner["method"] == "local tool map and live ancestry"
                session.record(row)
            group, = session.snapshot(True)["groups"].values()
            assert group.options()[1] == component
            lines = " ".join(dashboard.peer_text(group))
            assert ("OpenCode → Tool child bridge → MCP docs" if "via" in component else
                    "OpenCode → MCP docs") in lines
        pin = folder / "pin"
        check = subprocess.run([sys.executable, "-B", harnesswatch.__file__, "--review", journal, "--pin", pin],
                               capture_output=True, check=True, timeout=5)
        assert b"MCP docs via bridge" in check.stdout and b"canary-" not in pin.read_bytes()


if __name__ == "__main__":
    if sys.platform != "darwin":
        raise SystemExit("Requires macOS")
    parser = argparse.ArgumentParser()
    parser.add_argument("--desktop", action="store_true")
    with tempfile.TemporaryDirectory() as folder:
        verify(Path(folder), parser.parse_args().desktop)
