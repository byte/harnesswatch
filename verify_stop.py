"""Interrupt a real CLI under backpressure and with a live connected UDP socket."""
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

import reports


CLIENT = r"""
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 3) return 1;
    struct sockaddr_in dst = {.sin_len=sizeof(dst), .sin_family=AF_INET,
        .sin_addr={htonl(INADDR_LOOPBACK)}, .sin_port=htons(atoi(argv[1]))};
    int fd = -1;
    while (getchar() != EOF) {
        if (fd < 0) {
            fd = socket(AF_INET, SOCK_DGRAM, 0);
            if (fd < 0 || connect(fd, (void *)&dst, sizeof(dst))) return 2;
        }
        if (send(fd, "H", 1, 0) != 1) return 3;
        if (*argv[2] == 'b') {
            close(fd);
            fd = -1;
        }
    }
    return 0;
}
"""


def wait_for(pipe, marker):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if not select.select([pipe], [], [], 1)[0]:
            continue
        line = pipe.readline()
        if not line:
            break
        if marker in line:
            return
    raise RuntimeError("watch did not reach expected state")


def check(binary, scenario):
    burst = scenario == "burst"
    expected = 1000 if burst else 2
    path = binary.parent / scenario
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(3)
        port = receiver.getsockname()[1]
        args = [sys.executable, "-B", "harnesswatch.py", "--backend", "events",
                "--network-only", "--include-local", "--verbose", "--save", str(path)]
        if scenario == "deadline":
            args.extend(["--seconds", "1"])
        with subprocess.Popen([binary, str(port), scenario], stdin=subprocess.PIPE) as client, \
                subprocess.Popen(args, start_new_session=True, bufsize=0,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE) as watch:
            try:
                wait_for(watch.stdout, b" LIVE events |")
                # Withhold verbose output while real short sockets fill the pipe.
                for i in range(expected):
                    client.stdin.write(b".")
                    client.stdin.flush()
                    if receiver.recv(2) != b"H":
                        raise RuntimeError("unexpected datagram")
                    if not burst and i == 0:
                        wait_for(watch.stdout, f"udp4 127.0.0.1 port {port} ".encode())
                        time.sleep(0.85 if scenario == "deadline" else 0.1)
                if watch.poll() is not None or os.getpgid(watch.pid) != watch.pid:
                    raise RuntimeError("expected isolated test session")
                start = time.monotonic()
                if scenario != "deadline":
                    os.killpg(watch.pid, signal.SIGINT)
                _, errors = watch.communicate(timeout=10)
                elapsed = time.monotonic() - start
            finally:
                if watch.poll() is None:
                    watch.terminate()
    rows = list(reports.read(path))
    local = [r for r in rows if r.get("ip") == "127.0.0.1" and r.get("port") == port
             and r.get("app") == "Amp" and r.get("protocol") == "udp4"
             and r["event"] in ("FIRST", "TRANSFER")]
    ids = {r["flow"] for r in local if r["event"] == "FIRST"}
    ends = {r["flow"] for r in rows if r["event"] == "END"}
    # These are fresh controlled sockets whose entire lifetime is known.
    first = [r["first_sent"] for r in local if r["event"] == "FIRST" and r.get("first_sent") is not None]
    changes = [r["sent_delta"] for r in rows if r["event"] == "TRANSFER"
               and r.get("flow") in ids and r.get("sent_delta") is not None]
    sent = sum(first) + sum(changes)
    review = subprocess.run([sys.executable, "-B", "harnesswatch.py", "--review", str(path)],
                            capture_output=True, timeout=20, check=True).stdout.decode()
    # Review now separates all Amp UDP socket readings from peer labels.
    # The receiver comparison above remains scoped to the controlled client.
    heading = "Amp udp4 | socket readings | address observed |"
    summary = review.partition(heading)[2].splitlines()
    all_first = {r["flow"]: r for r in rows if r["event"] == "FIRST"
                 and r.get("app") == "Amp" and r.get("protocol") == "udp4"}
    group_first = [r["first_sent"] for r in all_first.values()
                   if not r.get("counter_continuation") and r.get("first_sent") is not None]
    group_changes = [r["sent_delta"] for r in rows if r["event"] == "TRANSFER"
                     and r.get("flow") in all_first and r.get("sent_delta") is not None]
    initial = f"{sum(group_first):,} B" if group_first else "unknown"
    growth = f"{sum(group_changes):,} B" if group_changes else "unknown"
    reviewed = (len(summary) >= 3 and f"first sight | sent {initial} |" in summary[1]
                and f"growth | sent {growth} |" in summary[2]
                and f"Amp udp4 127.0.0.1 {port} | first sightings " in review)
    print(f"{scenario} | {len(ids)} first | {len(ids & ends)} end | "
          f"{sent}/{expected} bytes | first {sum(first)} | growth {sum(changes)} | review {reviewed} | stop {elapsed:.3f}s | exit {watch.returncode}")
    return (reviewed and not watch.returncode and not errors and not client.returncode and sent == expected
            and len(ids) == (expected if burst else 1) and (not burst or ids <= ends))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        binary = Path(folder) / "amp"
        subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", binary],
                       input=CLIENT.encode(), check=True)
        sys.exit(int(not all([check(binary, mode) for mode in ("held", "burst", "deadline")])))
