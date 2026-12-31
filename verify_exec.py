"""Opt-in macOS and Linux loopback regression for TCP sockets inherited across exec."""
import argparse
from pathlib import Path
import shutil
import socket
import subprocess
import sys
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
#ifdef RESUME
    sleep(2);
    if (send(fd, "later", 5, 0) != 5) return 6;
    char c;
    if (read(0, &c, 1) != 1) return 7;
#else
    if (delay) sleep(2);
#endif
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
#ifdef FIRST
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {
#ifdef __APPLE__
        .sin_len=sizeof(a),
#endif
        .sin_family=AF_INET,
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


def sampled_trial(folder, target):
    # Keep the same process start and TCP tuple, optionally the same basename.
    # Hold the connection through the final sample.
    from harnesswatch import live, now
    import portable
    compiler = "/usr/bin/clang" if sys.platform == "darwin" else (
        shutil.which("cc") or shutil.which("clang") or shutil.which("clang-18"))
    if not compiler:
        raise RuntimeError("a local C compiler is required")
    second = folder / "other" / target.lower()
    second.parent.mkdir(exist_ok=True)
    for binary, flags in ((folder / "amp", ["-DFIRST"]), (second, ["-DRESUME"])):
        subprocess.run([compiler, *flags, "-x", "c", "-", "-o", binary],
                       input=CLIENT.encode(), check=True, timeout=60)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]
        first, growth, breaks = [], [], []

        def emit(kind, app, detail, **row):
            if row.get("ip") != "127.0.0.1" or row.get("port") != port:
                return
            if kind == "FIRST":
                first.append((app, row["first_sent"], row["subject"]["process"]))
                if len(first) == 1:
                    client.stdin.write(b"x")
                    client.stdin.flush()
                if row.get("discontinuity"):
                    breaks.append(row["flow"])
            if kind == "TRANSFER":
                growth.append((app, row["sent_delta"]))

        with subprocess.Popen([folder / "amp", str(port), second, "1"], stdin=subprocess.PIPE) as client:
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(4)
                    if conn.recv(3, socket.MSG_WAITALL) != b"abc":
                        raise RuntimeError("wrong starting bytes")
                    monitor = Monitor(emit, include_local=True)
                    if sys.platform == "linux":
                        portable.watch(monitor, "linux", 5, now)
                    else:
                        live(monitor, None, 5)
                    if conn.recv(15, socket.MSG_WAITALL) != b"0123456789later":
                        raise RuntimeError("wrong inherited socket bytes")
                    client.stdin.write(b"x")
                    client.stdin.flush()
                    if client.wait(timeout=3):
                        raise RuntimeError("client failed")
            finally:
                if client.poll() is None:
                    client.kill()
    print("Sampled Amp to", target, "| receiver bytes 18 | first readings", [n for _, n, _ in first],
          "| growth", growth, "| breaks", len(breaks))
    if ([(app, n) for app, n, _ in first] != [("Amp", 3), (target, None)] or first[0][2] == first[1][2]
            or growth != [(target, 5)] or len(breaks) != 1):
        raise RuntimeError("sampled image transition not isolated")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sampled", action="store_true", help="check same-name and cross-app exec with the OS sampler")
    args = parser.parse_args()
    if sys.platform != "darwin" and not (sys.platform == "linux" and args.sampled):
        parser.error("requires macOS or Linux with --sampled")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        if args.sampled:
            sampled_trial(folder, "Amp")
            sampled_trial(folder, "OpenCode")
            return
        for name, flags in (("amp", ["-DFIRST"]), ("claude", [])):
            subprocess.run(["/usr/bin/clang", *flags, "-x", "c", "-", "-o", folder / name],
                           input=CLIENT.encode(), check=True, timeout=60)
        for mode in ("control", "exec", "exec-then-exit"):
            trial(folder, mode)


if __name__ == "__main__":
    main()
