"""Opt-in macOS loopback regression for TCP sockets inherited across exec."""
from pathlib import Path
import socket
import subprocess
import tempfile
import threading

from eventsource import helper, stream
from flows import Flows
from harnesswatch import Monitor


# Controlled local executables. Neither program invokes any vendor software.
CLIENT = r"""
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <arpa/inet.h>

static int finish(int fd, int delay) {
    if (send(fd, "0123456789", 10, 0) != 10) return 5;
    if (delay) sleep(2);
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
#ifdef FIRST
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_len=sizeof(a), .sin_family=AF_INET,
        .sin_port=htons(atoi(argv[1])), .sin_addr={htonl(INADDR_LOOPBACK)}};
    if (connect(fd, (void *)&a, sizeof(a))) return 1;
    if (send(fd, "abc", 3, 0) != 3) return 2;
    char c;
    if (read(0, &c, 1) != 1) return 3;
    if (argc == 2) return finish(fd, 0);
    char num[32];
    snprintf(num, sizeof(num), "%d", fd);
    execl(argv[2], argv[2], num, argv[3], NULL);
    return 4;
#else
    return finish(atoi(argv[1]), atoi(argv[2]));
#endif
}
"""


def trial(folder, mode):
    ready = threading.Event()
    counted = threading.Event()
    done = threading.Event()
    errors = []
    records = []

    def emit(kind, app, detail, **fields):
        records.append(kind)

    monitor = Monitor(emit)
    flows = Flows(monitor, include_local=True)
    with socket.socket() as listener, helper() as watcher:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]

        def consume():
            tracked = set()
            try:
                for e in stream(watcher, 20):
                    if e["kind"] == "pulse":
                        ready.set()
                    if e["kind"] == "gap":
                        errors.append("collector gap")
                    if e["kind"] == "flow" and e["ip"] == "127.0.0.1" and e["port"] == port:
                        tracked.add(e["id"])
                    if e.get("id") not in tracked:
                        continue
                    flows.accept(e)
                    if e["kind"] == "flow" and e.get("tx") == 3:
                        counted.set()
                    if e["kind"] in ("owner_changed", "end"):
                        break
            except Exception as exc:
                errors.append(type(exc).__name__)
            finally:
                done.set()

        reader = threading.Thread(target=consume, daemon=True)
        reader.start()
        if not ready.wait(8):
            raise RuntimeError("no provider heartbeat")
        command = [folder / "amp", str(port)]
        if mode != "control":
            command.extend([folder / "claude", "1" if mode == "exec" else "0"])
        with subprocess.Popen(command, stdin=subprocess.PIPE) as client:
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(5)
                    if conn.recv(3, socket.MSG_WAITALL) != b"abc" or not counted.wait(5):
                        raise RuntimeError("first send was not observed")
                    client.stdin.write(b"x")
                    client.stdin.flush()
                    if conn.recv(10, socket.MSG_WAITALL) != b"0123456789":
                        raise RuntimeError("second send did not arrive")
                if client.wait(timeout=5) or not done.wait(5):
                    raise RuntimeError("client or observation failed to complete")
            finally:
                if client.poll() is None:
                    client.kill()
        reader.join(1)
    charged = monitor.initial["Amp"] + monitor.traffic["Amp"]
    gaps = monitor.losses["owner discontinuity"]
    print(mode, "receiver bytes", 13, "original owner bytes", charged, "identity gaps", gaps)
    changed = mode != "control"
    if (errors or charged != (3 if changed else 13) or gaps != int(changed)
            or records.count("FIRST") != 1 or records.count("END") != 1 or flows.active):
        raise RuntimeError("ownership or lifecycle mismatch")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name, flags in (("amp", ["-DFIRST"]), ("claude", [])):
            subprocess.run(["/usr/bin/clang", *flags, "-x", "c", "-", "-o", folder / name],
                           input=CLIENT.encode(), check=True, timeout=60)
        for mode in ("control", "exec", "exec-then-exit"):
            trial(folder, mode)


if __name__ == "__main__":
    main()
