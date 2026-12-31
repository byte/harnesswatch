"""Opt-in local transport validation. All generated traffic stays on loopback."""
import argparse
import collections
from contextlib import ExitStack
import math
import os
import socket
import threading
import time

from eventsource import helper, stream


def run(n, rate, only=None, concurrent=1):
    ready = threading.Event()
    errors = []
    observed = collections.defaultdict(list)
    closed = set()
    gaps = collections.Counter()
    system_failures = collections.Counter()
    beats = collections.deque(maxlen=2)
    drained = threading.Event()
    final_send = None
    longest_interval = 0
    peak_load = 0
    ports = {}
    stopping = threading.Event()
    # Sender IDs only. A short source can first arrive with its final
    # counters or start at zero and receive additional updates before removal.
    last_sent = {}
    unknown = collections.Counter()
    active = None
    received = collections.defaultdict(list)
    start = time.monotonic()

    with helper(test=True) as proc:
        def read():
            nonlocal longest_interval, peak_load
            try:
                for e in stream(proc):
                    if e["kind"] == "pulse":
                        if not ready.is_set():
                            print("receive buffer bytes", e.get("buffer") or "unknown", flush=True)
                        if e.get("hostFailures") is None:
                            gaps["system counters unavailable"] += 1
                        else:
                            system_failures.update(e["hostFailures"])
                        beats.append(time.monotonic())
                        if len(beats) == 2:
                            longest_interval = max(longest_interval, beats[-1] - beats[0])
                        peak_load = max(peak_load, os.getloadavg()[0])
                        if final_send and beats[0] >= final_send:
                            drained.set()
                        ready.set()
                    elif e["kind"] == "gap":
                        gaps[e["reason"]] += e.get("count", 1)
                    elif e["kind"] in ("unverified", "owner_changed"):
                        gaps[e["kind"]] += 1
                    elif e["kind"] == "end":
                        closed.add(e["id"])
                    elif e["kind"] == "flow":
                        token = e["id"]
                        if token in last_sent:
                            previous = last_sent[token]
                            if previous is not None and e["tx"] is not None and e["tx"] < previous:
                                gaps["counter reset"] += 1
                            last_sent[token] = e["tx"]
                            continue
                        # Match both transport and address: ephemeral client
                        # ports can overlap a listener from a previous case.
                        label = ports.get((e["proto"], e["ip"], e["port"]))
                        if not e["port"] and e["proto"] == "UDP":
                            label = active
                        if label is None:
                            continue
                        last_sent[token] = e["tx"]
                        observed[label, e["local"]].append((e["id"], time.monotonic()))
                        if not e["port"]:
                            unknown[label] += 1
            except Exception as exc:
                if not stopping.is_set():
                    errors.append(str(exc))

        thread = threading.Thread(target=read, daemon=True)
        thread.start()
        if not ready.wait(16):
            raise RuntimeError("no heartbeat")
        print("TEST loopback only, readiness ms", round(1000 * (time.monotonic() - start)), flush=True)
        for family, host in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
            for mode in ("tcp", "udp", "sendto"):
                label = mode + ("4" if family == socket.AF_INET else "6")
                if only and only != label:
                    continue
                kind = socket.SOCK_STREAM if mode == "tcp" else socket.SOCK_DGRAM
                with socket.socket(family, kind) as srv:
                    srv.settimeout(2)
                    srv.bind((host, 0))
                    if mode == "tcp":
                        srv.listen()
                    addr = srv.getsockname()
                    transport = "TCP" if mode == "tcp" else "UDP"
                    ports[transport, host, addr[1]] = label
                    active = label
                    begin = deadline = time.monotonic()
                    with ExitStack() as group:
                        pending = []
                        for i in range(n):
                            if not thread.is_alive():
                                raise RuntimeError(f"collector stopped during {label} at {i}: {errors}")
                            client = group.enter_context(socket.socket(family, kind))
                            client.settimeout(2)
                            before = time.monotonic()
                            if mode == "sendto":
                                client.sendto(b"H", addr)
                            else:
                                client.connect(addr)
                                client.sendall(b"H")
                            if mode == "tcp":
                                sock, remote = srv.accept()
                                group.enter_context(sock)
                                sock.settimeout(2)
                                data = sock.recv(1)
                            else:
                                data, remote = srv.recvfrom(2)
                            if data != b"H":
                                raise RuntimeError("receiver mismatch")
                            pending.append((remote[1], before))
                            if len(pending) == concurrent or i + 1 == n:
                                # Overlap real socket lifetimes, then exercise
                                # removal bursts with one receiver-confirmed byte each.
                                group.close()
                                ended = time.monotonic()
                                received[label].extend((p, t, ended - t) for p, t in pending)
                                pending.clear()
                            deadline = max(deadline + 1 / rate, time.monotonic() - 0.05)
                            time.sleep(max(0, deadline - time.monotonic()))
                    print(label, "delivered", n, "per second",
                          round(n / (time.monotonic() - begin), 2), flush=True)
        final_send = time.monotonic()
        if not drained.wait(12):
            errors.append("no two post-workload heartbeats within 12s")
        if proc.poll() is not None:
            errors.append("unexpected helper exit")
        stopping.set()
        proc.terminate()
        proc.wait(timeout=3)
        thread.join(2)
        if thread.is_alive():
            errors.append("reader did not stop")

    def pct(values, p):
        if values:
            return round(1000 * sorted(values)[math.ceil(len(values) * p) - 1], 3)

    failed = bool(gaps or errors)
    for label, items in received.items():
        latency, life = [], []
        missing_close = wrong_bytes = 0
        for port, when, duration in items:
            life.append(duration)
            matches = observed[label, port]
            if matches and matches[0][1] >= when:
                flow, seen = matches.pop(0)
                latency.append(seen - when)
                missing_close += flow not in closed
                wrong_bytes += last_sent[flow] != 1
        extra = sum(len(v) for (group, _), v in observed.items() if group == label)
        print(label, "observed", len(latency), "without destination", unknown[label], "missing closure", missing_close,
              "extra", extra, "unreconciled byte counters", wrong_bytes, "p50/p95/p99 ms",
              [pct(latency, x) for x in (.50, .95, .99)], "socket lifetime p99 ms", pct(life, .99))
        failed |= len(latency) != n or bool(extra or missing_close or wrong_bytes)
    print("gaps", dict(gaps), "errors", errors)
    print("peak 1-minute load", round(peak_load, 2), "max pulse interval s",
          round(longest_interval, 3), "system delivery failures", dict(system_failures))
    # These belong to the whole host. Flag degraded coverage separately
    # even when this receiver's own attempts all match.
    if failed:
        return 1
    # Separate signal loss from missing destination metadata.
    return 2 if unknown or system_failures else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--per-case", type=int, default=1000)
    parser.add_argument("--rate", type=int, default=100)
    parser.add_argument("--only", choices=("tcp4", "udp4", "sendto4", "tcp6", "udp6", "sendto6"))
    parser.add_argument("--concurrent", type=int, default=1,
                        help="keep this many clients open per group before closing them together")
    args = parser.parse_args()
    if not 1 <= args.concurrent <= 64:
        parser.error("select 1..64 concurrent clients")
    if not 0 < args.per_case <= 10000 or not 0 < args.rate <= 1000:
        parser.error("select 1..10000 attempts per case and 1..1000 attempts per second")
    raise SystemExit(run(args.per_case, args.rate, args.only, args.concurrent))
