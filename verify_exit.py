"""Observe real single-send macOS processes that exit immediately on loopback."""
import argparse
from collections import Counter
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time

from eventsource import helper, stream
from reports import OWNER_GAPS
from verify_apps import identity


CLIENT = r"""
#include <arpa/inet.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    char c;
    if (read(0, &c, 1) != 1) return 1;
    struct sockaddr_in a = {.sin_len=sizeof(a), .sin_family=AF_INET,
        .sin_port=htons(atoi(argv[1])), .sin_addr={htonl(INADDR_LOOPBACK)}};
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (connect(fd, (void *)&a, sizeof(a))) return 2;
    if (send(fd, "X", 1, 0) != 1) return 3;
    close(fd);
    if (argc > 2 && read(0, &c, 1) != 1) return 4;
    return 0;
}
"""


def run(directory, count, after_reap=False):
    binary = directory / "amp"
    alternate = directory / "other/amp"
    alternate.parent.mkdir()
    for path, byte in ((binary, "X"), (alternate, "Y")):
        subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", path],
                       input=CLIENT.replace('"X"', f'"{byte}"').encode(),
                       check=True, capture_output=True, timeout=60)
    ready, stop = threading.Event(), threading.Event()
    matched, confirmed, removed = {}, {}, set()
    notices = Counter()
    reasons = Counter()
    last_missing = 0
    with socket.socket(type=socket.SOCK_DGRAM) as server, helper() as observer:
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        port = server.getsockname()[1]

        def consume():
            nonlocal last_missing
            try:
                for event in stream(observer):
                    if stop.is_set():
                        break
                    if event["kind"] == "pulse":
                        ready.set()
                        if event.get("hostFailures") or event.get("dropped"):
                            notices["delivery"] += 1
                    elif event["kind"] == "gap":
                        notices["gap"] += 1
                    elif event["kind"] == "unverified" and event["hint"] == "Amp":
                        notices["name only (all Amp candidates)"] += 1
                        code = event.get("gap")
                        if (code not in OWNER_GAPS or
                                any(k in event for k in ("ip", "port", "local", "owner", "pid", "image", "process"))):
                            notices["invalid owner notice"] += 1
                        else:
                            reasons[code] += 1
                            if code == "no-snapshot":
                                last_missing = event["callbackNs"]
                    elif event["kind"] == "flow" and event["ip"] == "127.0.0.1" and event["port"] == port:
                        owner = event["owner"]
                        key = owner["process"]
                        if key in matched and matched[key]["id"] != event["id"]:
                            notices["duplicate"] += 1
                        matched[key] = event
                    elif event["kind"] == "end":
                        removed.add(event["id"])
            except Exception:
                notices["reader failed"] += 1

        reader = threading.Thread(target=consume, daemon=True)
        reader.start()
        if not ready.wait(10):
            raise RuntimeError("no heartbeat")

        def send(mode):
            path = alternate if mode == "other image" else binary
            args = [path, str(port)] + (["prime"] if mode == "prime" else [])
            with subprocess.Popen(args, stdin=subprocess.PIPE) as child:
                # Read ground truth before the only socket is created. The
                # observer never receives the client PID or this reference.
                key, image = identity(child.pid)
                if not image or key in confirmed:
                    raise RuntimeError("invalid test identity")
                child.stdin.write(b"x")
                child.stdin.flush()
                if mode == "immediate wait":
                    if child.wait():
                        raise RuntimeError("client failed")
                data, source = server.recvfrom(8)
                if data != (b"Y" if path == alternate else b"X"):
                    raise RuntimeError("wrong datagram")
                confirmed[key] = mode, source[1], image
                if mode == "prime":
                    deadline = time.monotonic() + 3
                    while key not in matched and time.monotonic() < deadline:
                        time.sleep(0.001)
                    child.stdin.write(b"x")
                    child.stdin.flush()
                elif mode != "immediate wait":
                    # The client exits on its own. Only parent wait timing differs.
                    time.sleep(0.010)
                if child.wait(timeout=5):
                    raise RuntimeError("client failed")

        try:
            send("cold")
            for i in range(count):
                # Refresh only through another real path-verified launch. Do
                # not let a long run silently turn into a cache expiry test.
                if i % 100 == 0:
                    send("prime")
                if not i:
                    send("other image")
                send("immediate wait")
                send("10ms wait")
            if after_reap:
                # Pause only this verifier's helper. Do not expose client
                # identity to the helper or try to join anonymous notices.
                observer.send_signal(signal.SIGSTOP)
                try:
                    _, status = os.waitpid(observer.pid, os.WUNTRACED)
                    if not os.WIFSTOPPED(status):
                        raise RuntimeError("observer stop was not confirmed")
                    send("already reaped")
                    # Earlier warnings or queued pre-stop frames cannot
                    # satisfy this negative control.
                    resume_at = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
                finally:
                    observer.send_signal(signal.SIGCONT)
            time.sleep(1.5)
        finally:
            stop.set()
            reader.join(3)
    early = Counter()
    recovered = Counter()
    observed = Counter()
    missing = Counter()
    errors = 0
    for key, (mode, local, image) in confirmed.items():
        if key not in matched:
            missing[mode] += 1
            continue
        row = matched[key]
        owner = row["owner"]
        if (row["local"] != local or row["id"] not in removed or row["tx"] != 1
                or owner["app"] != "Amp" or owner["image"] != image
                or owner["uid"] != os.getuid() or row["proto"] != "UDP"):
            errors += 1
        observed[mode] += 1
        if owner.get("exit_snapshot"):
            recovered[mode] += 1
            early[mode] += int(bool(owner.get("early_snapshot")))
    for mode in ("cold", "prime", "other image", "immediate wait", "10ms wait"):
        print(mode, "matched", observed[mode], "/", observed[mode] + missing[mode],
              "via exit snapshot", recovered[mode], "captured before path lookup", early[mode])
    print("Name hints across all Amp candidates", dict(reasons))
    if after_reap:
        print("Forced delayed lookup | receiver 1 | attributed", observed["already reaped"])
        if observed["already reaped"] or last_missing < resume_at:
            errors += 1
    print("errors", errors, "extras", len(matched.keys() - confirmed.keys()), "notices", dict(notices))
    if (errors or matched.keys() - confirmed.keys() or missing["prime"] or recovered["other image"] or recovered["cold"]
            or reader.is_alive() or any(n for k, n in notices.items() if not k.startswith("name only"))):
        return 1
    return 2 if missing["immediate wait"] or missing["10ms wait"] else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--after-reap", action="store_true",
                        help="hold the test observer until one extra client has been reaped")
    args = parser.parse_args()
    if not 1 <= args.count <= 1000:
        parser.error("use 1 to 1000 clients per wait mode")
    with tempfile.TemporaryDirectory() as tmp:
        raise SystemExit(run(Path(tmp), args.count, args.after_reap))
