"""Opt-in macOS CLI timing test with a controlled local client, never vendor traffic."""
import argparse
from collections import Counter, defaultdict, deque
import json
import math
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


# Give the disposable executable a selected CLI name to exercise the kernel path
# classifier. It can only send a single fixed byte per request on loopback.
CLIENT = r"""
#include <arpa/inet.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
int main(int argc, char **argv) {
    int refused = argc == 2;
    unsigned port;
    while (scanf("%u", &port) == 1) {
        if (!port || port > 65535) return 1;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return 2;
        struct sockaddr_in addr = {.sin_len=sizeof(addr), .sin_family=AF_INET,
            .sin_addr={htonl(INADDR_LOOPBACK)}, .sin_port=htons(port)};
        if (connect(fd, (void *)&addr, sizeof(addr))) {
            if (errno != ECONNREFUSED) return 3;
            putchar('R');
        } else {
            if (refused) return 5; // The released port was claimed. Never write.
            if (send(fd, "H", 1, 0) != 1) return 4;
            putchar('S');
        }
        close(fd);
        fflush(stdout);
    }
    return 0;
}
"""
CLIENTS = {"amp": b"Amp", "opencode": b"OpenCode", "computer-use": b"Codex"}


def patterns(name):
    app = re.escape(CLIENTS[name])
    first = re.compile(rb"\sFIRST\s+" + app + rb"\s+flow (\d+) \| tcp4 127\.0\.0\.1 port (\d+) "
                       rb".*\| local port (\d+|unknown)")
    state = re.compile(rb"\s(END|CONNECTED|ATTEMPT)\s+" + app + rb"\s+flow (\d+) ")
    return first, state


TIMINGS = re.compile(rb"\| ms age ([0-9.]+|unknown) pipe ([0-9.]+) CLI ([0-9.]+)")


def notice_category(line):
    # There may be traffic from other running apps. Never retain unknown text.
    for fragment, category in (
        (b" Output delayed over ", "output delayed"),
        (b"log scan limited", "log history truncated"),
        (b"log format unrecognized", "log format unrecognized"),
        (b"scan overdue", "overdue evidence"),
        (b"scan incomplete at stop", "evidence incomplete at stop"),
        (b"Claude storage scan incomplete", "Claude storage incomplete"),
        (b"malformed or oversized candidates", "log candidates skipped"),
        (b"Statsig database", "Statsig unavailable"),
        (b"cache unavailable", "cache unavailable"),
        (b" Peer first seen over ", "late first sighting"),
        (b"macOS socket event delivery failed", "kernel delivery"),
        (b"System delivery counters unavailable", "kernel counters unavailable"),
        (b"OS removed a source", "incomplete source"),
        (b"Event heartbeat delayed", "late heartbeat"),
        (b"event heartbeat did not recover", "heartbeat timeout"),
        (b"event provider exited", "provider exit"),
        (b"no observable kernel socket sources", "no kernel sources"),
        (b"invalid native event frame", "invalid frame"),
        (b"event frame exceeds limit", "oversize frame"),
        (b"final counter refresh timed out", "refresh timeout"),
        (b"starting a new coverage interval", "interval reset"),
        (b"sequence", "sequence gap"),
        (b"native pipe drops", "pipe drop"),
        (b"unverified owner", "owner unavailable"),
        (b"unknown UDP destination", "missing destination"),
    ):
        if fragment in line:
            return category
    return "other coverage notice"


def measure(client, watch, n, refused, stall_output, with_evidence=False, chrome=False, name="amp", preview=False):
    first_pattern, state_pattern = patterns(name)
    seen = defaultdict(deque)
    # Only consider the exact local ports allocated by this receiver.
    targets = set()
    states = defaultdict(set)
    previews = Counter()
    direction_missing = set()
    notices = Counter()
    evidence = Counter()
    ready = threading.Event()
    paused = False

    def consume():
        nonlocal paused
        # Never save or print unrelated application output.
        for line in watch.stdout:
            arrival = time.monotonic()
            if b"Chrome Default Claude cache enabled" in line:
                evidence["chrome enabled"] += 1
            if b" LIVE events |" in line:
                ready.set()
            if b"Reading local history alongside live traffic" in line:
                evidence["started"] += 1
            for kind in (b"HISTORY", b"LOG", b"CACHE", b"MARKER"):
                if b" " + kind + b" " in line:
                    evidence[kind.decode()] += 1
            if b" GAP " in line:
                notices[notice_category(line)] += 1
            if b" Output caught up" in line:
                notices["output recovered"] += 1
            match = first_pattern.search(line)
            if match:
                flow, port = int(match[1]), int(match[2])
                if port in targets:
                    if preview:
                        if b"outbound initiation unknown" in line:
                            direction_missing.add(flow)
                        for action in ("Would deny", "Would allow", "Indeterminate"):
                            if ("PREVIEW " + action).encode() in line:
                                previews[action] += 1
                    local = int(match[3]) if match[3].isdigit() else None
                    match = TIMINGS.search(line)
                    timings = match.groups() if match else ()
                    seen[port, None if refused else local].append((arrival, flow, timings))
                    if stall_output and not paused:
                        paused = True
                        time.sleep(2)
            state = state_pattern.search(line)
            if state:
                states[int(state[2])].add(state[1])

    reader = threading.Thread(target=consume, daemon=True)
    reader.start()
    if not ready.wait(15):
        print("No live CLI readiness | exit", watch.poll(), "| notices", dict(notices))
        return 1
    expected = []
    load = []
    start = time.monotonic()
    for i in range(n):
        if watch.poll() is not None or not reader.is_alive():
            break
        with socket.socket() as server:
            server.settimeout(3)
            server.bind(("127.0.0.1", 0))
            port = server.getsockname()[1]
            targets.add(port)
            if refused:
                # Bound non-listening sockets can silently discard SYNs.
                # The client must confirm ECONNREFUSED for every attempt.
                server.close()
            else:
                server.listen()
            before = time.monotonic()
            client.stdin.write(f"{port}\n".encode())
            client.stdin.flush()
            if not refused:
                conn, peer = server.accept()
                with conn:
                    conn.settimeout(3)
                    if conn.recv(1) != b"H":
                        raise RuntimeError("receiver mismatch")
            if not select.select([client.stdout], [], [], 3)[0]:
                raise RuntimeError("client stalled")
            if client.stdout.read(1) != (b"R" if refused else b"S"):
                raise RuntimeError("unexpected connection outcome")
            expected.append(((port, None if refused else peer[1]), before))
        if i % 100 == 0:
            load.append(os.getloadavg()[0])
        time.sleep(max(0, start + (i + 1) / 100 - time.monotonic()))
        if (i + 1) % 10000 == 0:
            print("confirmed attempts", i + 1, flush=True)
    duration = time.monotonic() - start
    # Keep the client alive to isolate the display path from the exit race.
    if len(expected) == n:
        time.sleep(3)
    premature = watch.poll() is not None or not reader.is_alive() or len(expected) != n
    if not premature:
        watch.send_signal(signal.SIGINT)
    try:
        code = watch.wait(timeout=6)
    except subprocess.TimeoutExpired:
        print("Watch stop timeout | confirmed", len(expected), "of", n, "| notices", dict(notices))
        return 1
    reader.join(2)
    if reader.is_alive():
        print("Reader did not drain | confirmed", len(expected), "of", n, "| exit", code)
        return 1
    if premature or code:
        print("Incomplete watch | exit", code, "| premature", premature, "| target", n)
    latencies = []
    stages = defaultdict(list)
    events = Counter()
    for ports, before in expected:
        if seen[ports] and seen[ports][0][0] >= before:
            arrival, flow, timings = seen[ports].popleft()
            for name, millis in zip(("socket age", "callback to pipe", "pipe to CLI"), timings):
                if millis != b"unknown":
                    stages[name].append(float(millis))
            latencies.append((arrival - before) * 1000)
            events.update(states[flow])
    latencies.sort()
    extra = sum(len(rows) for rows in seen.values())
    print("refused" if refused else "received", len(expected), "displayed", len(latencies),
          "extra", extra, "states", {k.decode(): v for k, v in events.items()},
          "notices across all applications", dict(notices))
    if evidence:
        print("local evidence (aggregate only)", dict(evidence))
    if load:
        print("rate", round(len(expected) / duration, 2), "peak 1-minute load", round(max(load), 2))
    if chrome and not evidence["chrome enabled"]:
        print("Requested Chrome check was not enabled.")
        return 1
    if with_evidence and not evidence["started"]:
        print("Requested evidence scans did not start.")
        return 1
    if not latencies:
        return 1
    values = [latencies[math.ceil(len(latencies) * p) - 1] for p in (.5, .95, .99)]
    print("attempt through FIRST stdout p50/p95/p99 ms", [round(x, 3) for x in values])
    for name, times in stages.items():
        times.sort()
        print(name, len(times), "p50/p95/p99 ms",
              [times[math.ceil(len(times) * p) - 1] for p in (.5, .95, .99)])
    failed = (premature or code or len(latencies) != n or len(stages["pipe to CLI"]) != n or extra or events[b"END"] != n or
              (refused and events[b"CONNECTED"]) or values[1] > 500 or values[2] > 2000)
    if events[b"ATTEMPT"] != len(latencies) or (not refused and events[b"CONNECTED"] != len(latencies)):
        notices["partial TCP state metadata"] += 1
        print("Some confirmed client outcomes lacked corresponding TCP state metadata.")
    if preview:
        print("Hypothetical results", dict(previews), "| direction unknown at first", len(direction_missing),
              "| later ATTEMPT", sum(b"ATTEMPT" in states[flow] for flow in direction_missing))
        failed |= sum(previews.values()) != n or previews["Would allow"] > 0 or not previews["Would deny"]
    if stall_output:
        print("Deliberate two-second stdout stall included in latency.")
    return 1 if failed else 2 if notices else 0


def run(n, refused, stall_output, with_evidence=False, chrome=False, name="amp", preview=False):
    if name not in CLIENTS:
        raise ValueError("unknown controlled client")
    print("Controlled loopback client", name, "| no vendor requests")
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / name
        if name == "computer-use":
            binary = Path(tmp) / "Codex Computer Use.app/Contents/MacOS/SkyComputerUseService"
            binary.parent.mkdir(parents=True)
        subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", binary],
                       input=CLIENT.encode(), check=True, timeout=60)
        cli = Path(__file__).resolve().with_name("harnesswatch.py")
        command = [sys.executable, "-B", cli, "--backend", "events", "--include-local",
                   "--fields" if with_evidence else "--network-only", "--verbose"]
        if preview:
            draft = Path(tmp) / "draft.json"
            rule = dict(app=CLIENTS[name].decode(), action="deny", profile="test", protocol="tcp4",
                        port=[1, 65535], ip="127.0.0.1", component="bundle" if name == "computer-use" else "cli")
            draft.write_text(json.dumps(dict(schema=1, version=1, default="allow", isolate=[], rules=[rule])))
            command.extend(["--profile", "test", "--preview-rules", draft])
        if chrome:
            command.append("--chrome-default")
        with subprocess.Popen(command, stdout=subprocess.PIPE) as watch:
            try:
                args = [binary, "refused"] if refused else [binary]
                with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
                    try:
                        return measure(child, watch, n, refused, stall_output, with_evidence, chrome, name, preview)
                    finally:
                        if child.poll() is None:
                            child.kill()
            finally:
                if watch.poll() is None:
                    watch.terminate()
                    try:
                        watch.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        watch.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=int, default=1000)
    parser.add_argument("--refused", action="store_true")
    parser.add_argument("--with-evidence", action="store_true",
                        help="enable ordinary diagnostic scans alongside network capture")
    parser.add_argument("--chrome-default", action="store_true",
                        help="opt in to the Chrome Default Claude cache check during the run")
    parser.add_argument("--stall-output", action="store_true",
                        help="stop reading the dedicated CLI pipe for two seconds")
    parser.add_argument("--preview", action="store_true", help="simulate a loopback deny without activating it")
    parser.add_argument("--client", choices=CLIENTS, default="amp")
    args = parser.parse_args()
    if not 1 <= args.attempts <= 60000:
        parser.error("select 1..60000 attempts")
    if args.chrome_default and not args.with_evidence:
        parser.error("--chrome-default requires --with-evidence")
    raise SystemExit(run(args.attempts, args.refused, args.stall_output,
                         args.with_evidence, args.chrome_default, args.client, args.preview))
