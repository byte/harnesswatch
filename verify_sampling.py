"""Opt-in sampled miss measurement on real loopback, with aggregate output only."""
import argparse
from collections import Counter
from contextlib import contextmanager, ExitStack
import heapq
import os
import socket
import sys
import threading
import time

import harnesswatch as hw
import portable
from verify_portable import selected


@contextmanager
def measure_sweeps(trial):
    # Instrument collection only in this verifier. Record no socket data
    # from the operating system here, just the sweep's monotonic interval.
    original = portable.collect
    def measure(*args):
        start = time.monotonic()
        sample = original(*args)
        trial.sweeps.append((start, time.monotonic()))
        return sample
    try:
        portable.collect = measure
        yield
    finally:
        portable.collect = original


@contextmanager
def interpreter(windows_events=False):
    # Select the test interpreter in this verifier only. Keep the production
    # same-user checks, lifetime checks, public/local filter and sampler.
    if sys.platform != "darwin":
        with selected(sys.platform, windows_events=windows_events):
            yield
        return
    import macos
    paths = []
    macos.processes(paths.append, only=os.getpid())
    if len(paths) != 1:
        raise RuntimeError("test process image unavailable")
    original = hw.classify
    try:
        def classify(path, replay=False):
            if not replay and path == paths[0]:
                return "verifier"
            # Other real candidates still need the normal path checks.
            # Suppressing those would create false unresolved-owner gaps.
            return original(path, replay)

        hw.classify = classify
        yield
    finally:
        hw.classify = original


def bucket(seconds):
    for limit, label in ((0.01, "<10"), (0.1, "10-99"), (0.5, "100-499"), (1, "500-999")):
        if seconds < limit:
            return label
    return "1000+"


@contextmanager
def windows_decisions(trial):
    """Run one future-only subscription on a dedicated thread during sampling."""
    import windowsaudit
    ready = threading.Event()
    trial.native = Counter()

    def consume():
        try:
            for row in windowsaudit.feed(0, trial.stop.is_set, True):
                kind = row["kind"]
                if kind == "ready":
                    ready.set()
                elif kind in ("gap", "interval"):
                    trial.gaps["audit " + row["reason"]] += 1
                elif kind == "decision" and row["lifetime"][0] == os.getpid():
                    target = row["protocol"], row["ip"], row["port"]
                    if target in trial.targets:
                        if row["outcome"] == "permitted":
                            trial.native[target[0], row["local_port"]] += 1
                        else:
                            trial.gaps["audit blocked"] += 1
        except Exception as exc:
            trial.errors.append("audit " + type(exc).__name__)
            ready.set()

    reader = threading.Thread(target=consume, daemon=True)
    reader.start()
    try:
        if not ready.wait(6) or trial.errors:
            raise RuntimeError("Windows events unavailable, check --backend events --capabilities")
        yield
    finally:
        trial.stop.set()
        reader.join(6)
        if reader.is_alive():
            raise RuntimeError("Windows events did not stop")


@contextmanager
def compare_events(trial):
    """Use the macOS helper's parent PID filter during this same workload."""
    if sys.platform != "darwin":
        yield
        return
    from eventsource import helper, stream

    ready = threading.Event()
    trial.native = Counter()
    ids = set()

    def consume():
        try:
            for row in stream(process, stopping=trial.stop.is_set):
                kind = row["kind"]
                if kind == "pulse":
                    ready.set()
                    for key in ("dropped", "watchFailures", "undescribed"):
                        if row.get(key):
                            trial.gaps["native " + key] = row[key]
                    if row.get("hostFailures"):
                        trial.gaps["host delivery warning"] += 1
                    continue
                if kind in ("gap", "unverified", "owner_changed"):
                    trial.gaps["native " + kind] += 1
                if kind != "flow" or row["id"] in ids:
                    continue
                proto = row["proto"].lower() + ("6" if ":" in row["ip"] else "4")
                if (proto, row["ip"], row["port"]) in trial.targets:
                    ids.add(row["id"])
                    trial.native[proto, row["local"]] += 1
        except Exception as exc:
            trial.errors.append("native " + type(exc).__name__)
            ready.set()

    with helper(test=True) as process:
        reader = threading.Thread(target=consume, daemon=True)
        reader.start()
        try:
            if not ready.wait(16) or trial.errors:
                raise RuntimeError("native observer unavailable")
            yield
        finally:
            trial.stop.set()
            reader.join(6)
            if reader.is_alive():
                raise RuntimeError("native observer did not drain")


class Trial:
    def __init__(self, attempts, rate, windows_events=False):
        self.windows_events = windows_events
        self.attempts = attempts
        self.rate = rate
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.targets = {}
        self.times = {}
        self.sweeps = []
        self.held_intervals = {}
        self.tcp_counts = None
        self.recovered_udp = 0
        self.observed = Counter()
        self.gaps = Counter()
        self.native = None
        self.last = 0
        self.errors = []
        self.samples = self.blanks = 0
        self.losses = {}

    def event(self, kind, app, detail, **fields):
        if kind == "STATUS":
            if "LIVE sampled" in detail:
                self.ready.set()
            self.samples = fields.get("sample", self.samples)
            self.blanks = fields.get("missing_counter_rows", self.blanks)
            if "tcp_observations" in fields:
                self.tcp_counts = fields["tcp_readings"], fields["tcp_observations"]
                self.recovered_udp = fields.get("recovered_udp_rows", 0)
            self.losses = fields.get("losses", self.losses)
        if kind in ("GAP", "UNVERIFIED"):
            labels = ("malformed", "unresolved", "empty sample", "No nettop sample",
                      "process snapshot", "Process snapshot", "missing table", "access denied",
                      "closed or reused descriptor")
            label = next((name for name in labels if name in detail), "other")
            self.gaps["sampled " + label] += 1
        if kind == "FIRST" and app == "verifier":
            key = fields["protocol"], fields["ip"], fields["port"]
            if key in self.targets:
                self.observed[key[0], fields.get("local_port")] += 1

    def listen(self, stack):
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            for kind, name in ((socket.SOCK_STREAM, "tcp"), (socket.SOCK_DGRAM, "udp")):
                if name == "udp" and sys.platform == "win32" and not self.windows_events:
                    continue
                server = stack.enter_context(socket.socket(family, kind))
                server.settimeout(2)
                server.bind((host, 0))
                if name == "tcp":
                    server.listen()
                proto = name + ("4" if family == socket.AF_INET else "6")
                self.targets[proto, host, server.getsockname()[1]] = server

    def sender(self):
        pending = []
        used = set()

        def retire():
            _, key, start, client, remote = heapq.heappop(pending)
            self.held_intervals[key][1] = time.monotonic()
            client.close()
            self.times[key] = time.monotonic() - start
            if remote:
                remote.close()

        try:
            if not self.ready.wait(12) or self.stop.is_set():
                raise RuntimeError("no sample")
            begin = time.monotonic()
            for i in range(self.attempts):
                deadline = begin + i / self.rate
                while pending and pending[0][0] <= deadline:
                    if self.stop.wait(max(0, pending[0][0] - time.monotonic())):
                        return
                    retire()
                if self.stop.wait(max(0, deadline - time.monotonic())):
                    return
                for j, ((proto, host, port), receiver) in enumerate(self.targets.items()):
                    # Keep duplicate ephemeral ports reserved only while
                    # finding an unused key for this new socket.
                    with ExitStack() as retries:
                        for _ in range(32):
                            client = socket.socket(receiver.family, receiver.type)
                            try:
                                client.settimeout(2)
                                client.bind((host, 0))
                                key = proto, client.getsockname()[1]
                            except BaseException:
                                client.close()
                                raise
                            if key not in used:
                                break
                            retries.enter_context(client)
                        else:
                            raise RuntimeError("port reuse")
                    used.add(key)
                    remote = None
                    try:
                        start = time.monotonic()
                        client.connect((host, port))
                        client.sendall(b"H")
                        if proto.startswith("tcp"):
                            remote, origin = receiver.accept()
                            remote.settimeout(2)
                            data = remote.recv(1)
                        else:
                            data, origin = receiver.recvfrom(2)
                        if origin[:2] != (host, key[1]) or data != b"H":
                            raise RuntimeError("receiver mismatch")
                        self.held_intervals[key] = [time.monotonic(), None]
                        lifetime = (0, 0.04, 0.25, 0.75, 1.5)[(i + j) % 5]
                        heapq.heappush(pending, (start + lifetime, key, start, client, remote))
                    except BaseException:
                        client.close()
                        if remote:
                            remote.close()
                        raise
                    while pending and pending[0][0] <= time.monotonic():
                        retire()
            while pending:
                if self.stop.wait(max(0, pending[0][0] - time.monotonic())):
                    return
                retire()
            self.last = time.monotonic()
        except Exception as exc:
            self.errors.append(type(exc).__name__)
        finally:
            for _, _, _, client, remote in pending:
                client.close()
                if remote:
                    remote.close()

    def report(self):
        extra = set(self.observed) - self.times.keys()
        duplicates = sum(n - 1 for n in self.observed.values())
        if self.tcp_counts is not None:
            readings, total = self.tcp_counts
            source = "Windows EStats" if sys.platform == "win32" else "Linux TCP_INFO"
            print(source, "rows", readings, "of", total, "| missing", total - readings)
            if sys.platform != "win32":
                print("UDP rows recovered on reread", self.recovered_udp)
        elif self.sweeps:
            print("Sampled byte counters unavailable")
        else:
            print("rows with missing counters", self.blanks)
        print("sampled losses", {name: self.losses[name] for name in
              ("malformed", "unresolved", "missing table", "access denied", "empty sample",
               "closed or reused descriptor")
              if self.losses.get(name)})
        print("samples", self.samples, "notices", dict(self.gaps), "extra", len(extra),
              "duplicate FIRST", duplicates, "receiver errors", self.errors)
        inconclusive = (self.gaps or self.errors or not self.last or self.samples < 2
                        or len(self.times) != len(self.targets) * self.attempts)
        failed = bool(extra or duplicates)
        if self.native is not None:
            native_extra = set(self.native) - self.times.keys()
            repeat = sum(n - 1 for n in self.native.values())
            print("native extra", len(native_extra), "duplicates", repeat)
            failed |= bool(native_extra or repeat)
        for proto, _, _ in self.targets:
            delivered, matched = Counter(), Counter()
            for key, lifetime in self.times.items():
                if key[0] == proto:
                    label = bucket(lifetime)
                    delivered[label] += 1
                    if self.observed[key]:
                        matched[label] += 1
            print(proto, "matched/received by observed lifetime in ms",
                  " ".join(f"{k}={matched[k]}/{delivered[k]}" for k in
                           ("<10", "10-99", "100-499", "500-999", "1000+")))
            if self.native is not None:
                all_keys = {key for key in self.times if key[0] == proto}
                count = len(all_keys.intersection(self.native))
                print(proto, "native matched", count, "of", len(all_keys))
                failed |= count != len(all_keys)
            if self.windows_events and proto.startswith("udp"):
                print("  Windows sampled UDP destinations unavailable")
                if matched:
                    failed = True
                continue
            if self.sweeps:
                eligible = [key for key, (begin, end) in self.held_intervals.items()
                            if key[0] == proto and end is not None
                            and any(begin <= start and finish <= end for start, finish in self.sweeps)]
                missed = sum(not self.observed[key] for key in eligible)
                print(proto, "missed across a complete sweep", missed, "of", len(eligible))
                failed |= bool(missed)
            if not delivered["1000+"] or not matched["1000+"]:
                inconclusive = True
        return 1 if failed else 2 if inconclusive else 0

    def run(self):
        monitor = hw.Monitor(self.event, include_local=True)
        seconds = 5 + (self.attempts + self.rate - 1) // self.rate
        with ExitStack() as stack, interpreter(self.windows_events):
            self.listen(stack)
            if sys.platform != "darwin":
                stack.enter_context(measure_sweeps(self))
            stack.enter_context(windows_decisions(self) if self.windows_events else compare_events(self))
            worker = threading.Thread(target=self.sender, daemon=True)
            worker.start()
            try:
                if sys.platform == "darwin":
                    hw.live(monitor, None, seconds)
                else:
                    portable.watch(monitor, sys.platform, seconds, hw.now)
            finally:
                self.stop.set()
                self.ready.set()
                worker.join(3)
            if worker.is_alive():
                raise RuntimeError("sender did not stop")
        return self.report()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=int, default=1000)
    parser.add_argument("--rate", type=int, default=100)
    parser.add_argument("--windows-events", action="store_true",
                        help="also verify future WFP audit decisions against the same receiver")
    args = parser.parse_args()
    if args.windows_events and sys.platform != "win32":
        parser.error("--windows-events requires native Windows")
    if not 5 <= args.attempts <= 1000 or not 10 <= args.rate <= 250:
        parser.error("select 5..1000 attempts and 10..250 attempts/s per transport")
    print("Controlled interpreter, loopback only | no vendor classification test", flush=True)
    try:
        raise SystemExit(Trial(args.attempts, args.rate, args.windows_events).run())
    except (OSError, RuntimeError, hw.engine.Unavailable) as exc:
        print("INCONCLUSIVE", type(exc).__name__, "| check collector capabilities and loopback support")
        raise SystemExit(2)
