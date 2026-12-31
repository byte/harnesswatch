"""Opt-in local transport validation. All generated traffic stays on loopback."""
import argparse
import collections
import math
import socket
import threading
import time

from eventsource import helper, stream


def run(n, rate, only=None):
    ready = threading.Event()
    errors = []
    observed = collections.defaultdict(list)
    closed = set()
    gaps = collections.Counter()
    ports = {}
    stopping = threading.Event()
    first_seen = set()
    unknown = collections.Counter()
    active = None
    received = collections.defaultdict(list)
    start = time.monotonic()

    with helper(test=True) as proc:
        def read():
            try:
                for e in stream(proc):
                    if e["kind"] == "pulse":
                        ready.set()
                    elif e["kind"] == "gap":
                        gaps[e["reason"]] += e.get("count", 1)
                    elif e["kind"] == "end":
                        closed.add(e["id"])
                    elif e["kind"] == "flow":
                        # Match both transport and address: ephemeral client
                        # ports can overlap a listener from a previous case.
                        label = ports.get((e["proto"], e["ip"], e["port"]))
                        if not e["port"] and e["proto"] == "UDP":
                            label = active
                        if label is None or e["id"] in first_seen:
                            continue
                        first_seen.add(e["id"])
                        observed[label, e["local"]].append((e["id"], time.monotonic()))
                        if not e["port"]:
                            unknown[label] += 1
            except Exception as exc:
                if not stopping.is_set():
                    errors.append(str(exc))

        thread = threading.Thread(target=read, daemon=True)
        thread.start()
        if not ready.wait(8):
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
                    deadline = time.monotonic()
                    for i in range(n):
                        if not thread.is_alive():
                            raise RuntimeError(f"collector stopped during {label} at {i}: {errors}")
                        with socket.socket(family, kind) as client:
                            client.settimeout(2)
                            before = time.monotonic()
                            if mode == "sendto":
                                client.sendto(b"H", addr)
                            else:
                                client.connect(addr)
                                client.sendall(b"H")
                            if mode == "tcp":
                                sock, remote = srv.accept()
                                with sock:
                                    if sock.recv(1) != b"H":
                                        raise RuntimeError("receiver mismatch")
                            else:
                                data, remote = srv.recvfrom(1)
                                if data != b"H":
                                    raise RuntimeError("receiver mismatch")
                        received[label].append((remote[1], before, time.monotonic() - before))
                        deadline = max(deadline + 1 / rate, time.monotonic() - 0.05)
                        time.sleep(max(0, deadline - time.monotonic()))
                    print(label, "delivered", n, flush=True)
        time.sleep(2)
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
        missing_close = 0
        for port, when, duration in items:
            life.append(duration)
            matches = observed[label, port]
            if matches and matches[0][1] >= when:
                flow, seen = matches.pop(0)
                latency.append(seen - when)
                missing_close += flow not in closed
        extra = sum(len(v) for (group, _), v in observed.items() if group == label)
        print(label, "observed", len(latency), "without destination", unknown[label], "missing closure", missing_close,
              "extra", extra, "p50/p95/p99 ms",
              [pct(latency, x) for x in (.50, .95, .99)], "socket lifetime p99 ms", pct(life, .99))
        failed |= len(latency) != n or bool(extra or missing_close)
    print("gaps", dict(gaps), "errors", errors)
    if failed:
        return 1
    # Separate signal loss from missing destination metadata.
    return 2 if unknown else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--per-case", type=int, default=1000)
    parser.add_argument("--rate", type=int, default=100)
    parser.add_argument("--only", choices=("tcp4", "udp4", "sendto4", "tcp6", "udp6", "sendto6"))
    args = parser.parse_args()
    if not 0 < args.per_case <= 10000 or not 0 < args.rate <= 1000:
        parser.error("select 1..10000 attempts per case and 1..1000 attempts per second")
    raise SystemExit(run(args.per_case, args.rate, args.only))
