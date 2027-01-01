"""Explicit collector selection and runtime coverage reporting."""
from contextlib import contextmanager
import ipaddress
import signal
import threading
import time

import diagnostics
from eventsource import buffered, helper, stream, Unavailable
from flows import Continuity, Flows, SampledFlows, WatchClock


def capabilities(mode, observed=(), ready=False, diagnostics=True):
    """An attachment is evidence for that feed only, never every protocol."""
    native = mode == "events"
    sampled = mode == "sampled"
    live = native or sampled
    observed = set(observed)

    def cell(status, reason):
        return dict(status=status, reason=reason)

    def feature(name, reason):
        if not live:
            return cell("unavailable", "offline input")
        if sampled:
            return cell("sampled", "nettop snapshots may miss short sockets")
        if name in observed:
            return cell("verified", reason)
        return cell("untested", reason + ", no example in this probe")

    result = {
        "collector": cell(("sampled" if sampled else "verified") if ready else
                          ("untested" if live else "unavailable"),
                          ("nettop header and process data" if sampled else "native heartbeat")
                          if ready else ("awaiting readiness" if live else "offline input")),
        "owner": feature("owner", "same-user kernel path and lifetime, family inferred"),
        "direction": feature("direction", "TCP attempts when reported") if native else
                     cell("unavailable", "no initiator evidence"),
        "open": feature("open", "first socket description, may be inventory"),
        "close": cell("sampled", "estimated disappearance between snapshots") if sampled else
                 feature("close", "source removal, may differ from TCP close"),
        "bytes": feature("bytes", "socket counters, separate initial values"),
        "hostname": cell("unavailable", "numeric peers, offline annotations only"),
        "diagnostics": (cell("untested", "local records, live scan warns after 15s") if diagnostics and live
                        else cell("untested", "awaiting one-time scan") if diagnostics and mode == "history"
                        else cell("unavailable", "local checks disabled or offline replay")),
        "udp-sendto": cell("unavailable", "no reliable per-datagram destination"),
        "guest ownership": cell("unavailable", "host view may end at a proxy or VM"),
        "inspection": cell("unavailable", "no plaintext interception"),
    }
    for name in ("tcp4", "tcp6", "udp4", "udp6"):
        reason = ("reported socket address may be cached, datagram peer unknown"
                  if name.startswith("udp") else "socket with remote address")
        result[name] = feature(name, reason)
    for name in ("hold", "deny", "retry", "terminate"):
        result[name] = cell("unavailable", "observation only")
    return result


class EventIntervals:
    """Keep event identity and coverage scoped to one healthy reader interval."""
    def __init__(self, monitor):
        self.monitor = monitor
        self.number = 1
        self.processes = {}
        self.cgroups = {}
        self.last = None
        self.interrupted = False

    @staticmethod
    def _token(index, key, serial):
        if key not in index:
            if len(index) >= 4096:
                index.pop(next(iter(index)))
            index[key] = serial
        return index[key]

    def process(self, lifetime, serial):
        return self._token(self.processes, lifetime, serial)

    def cgroup(self, group, serial):
        return self._token(self.cgroups, group, serial)

    def reset(self, reason, **fields):
        self.number += 1
        self.processes.clear()
        self.cgroups.clear()
        self.interrupted = True
        fields.setdefault("missing_flows", None)
        self.monitor.send("GAP", "Monitor", f"{reason} | new coverage interval {self.number}",
                          interval=self.number, interval_reset=True, last_heartbeat=self.last, **fields)

    def heartbeat(self, item):
        self.last = item.get("heartbeat")
        if self.interrupted:
            self.interrupted = False
            self.monitor.send("RECOVER", "Monitor", f"Reader resumed | interval {self.number}",
                              interval=self.number, last_heartbeat=self.last)


def observed_features(item):
    if item["kind"] == "end":
        return {"close"}
    if item["kind"] != "flow":
        return set()
    features = {"owner", "open"}
    if item.get("port") and item.get("ip"):
        addr = ipaddress.ip_address(item["ip"])
        addr = getattr(addr, "ipv4_mapped", None) or addr
        features.add(item["proto"].lower() + str(addr.version))
    if item.get("rx") is not None and item.get("tx") is not None:
        features.add("bytes")
    if item["proto"] == "TCP" and (item.get("attempts") or item.get("state") == "SynSent"):
        features.add("direction")
    return features


def probe_sampled():
    from macos import feed, processes
    import os
    deadline = time.monotonic() + 10

    def heartbeat():
        if time.monotonic() > deadline:
            raise Unavailable("nettop probe timed out")

    if not processes(lambda path: "self", only=os.getpid()):
        raise Unavailable("process identity unavailable")
    header = process = False
    for line in feed(1, heartbeat):
        columns = line.split(",")
        if "bytes_in" in columns and "bytes_out" in columns:
            header = True
        elif header and len(columns) > 1 and columns[1].rpartition(".")[-1].isdigit():
            process = True
    if not process:
        raise Unavailable("no usable nettop process sample")


class Readers:
    def __init__(self, evidence, send):
        self.stop = threading.Event()
        self.threads = []
        self.send = send
        self.evidence = evidence
        self.completed = {}
        self.overdue = set()
        self.started = None
        self.unfinished = set()
        self.backlog = set()

    def start(self):
        self.started = time.monotonic()
        if self.evidence:
            self.send("STATUS", "Monitor", "Reading local history alongside live traffic")
            self.evidence.live_stop = self.stop
            for reader in self.evidence.readers():
                thread = threading.Thread(target=self.run, args=(reader,),
                                          name=reader.__name__, daemon=True)
                self.threads.append(thread)
                thread.start()

    def run(self, reader):
        failed = False
        while not self.stop.is_set():
            before = time.monotonic()
            try:
                if reader() is False:
                    # Still processing cache history. Recheck the directory for
                    # newer changes before continuing the backlog.
                    self.backlog.add(reader.__name__)
                    self.stop.wait(0.25)
                    continue
                self.backlog.discard(reader.__name__)
                # A long read can return a snapshot taken at the beginning.
                # Measure from that point, consistent with per-source health.
                self.completed[reader.__name__] = before, time.monotonic()
            except Exception as exc:
                if not failed:
                    self.send("GAP", "Monitor", f"{reader.__name__} failed ({type(exc).__name__})",
                              gap_scope="evidence")
                failed = True
            else:
                if failed:
                    self.send("RECOVER", "Monitor", f"{reader.__name__} resumed")
                failed = False
            if self.stop.wait(max(1, 10 - (time.monotonic() - before))):
                return

    def check_freshness(self):
        if self.started is None or not self.threads:
            return
        now = time.monotonic()
        for thread in self.threads:
            name = thread.name
            scan = self.completed.get(name)
            late = now - (self.started if scan is None else scan[0]) > diagnostics.FRESH_SECONDS
            if late == (name in self.overdue):
                continue
            label = "OpenCode log" if name == "logs" and getattr(self.evidence, "opencode_only", False) else name
            if late:
                self.overdue.add(name)
                self.send("GAP", "Monitor", f"{label} scan overdue, evidence may be stale", gap_scope="evidence")
            else:
                self.overdue.remove(name)
                self.send("RECOVER", "Monitor", f"{label} scan resumed, see source status", gap_scope="evidence")

    def health(self):
        # Keep the legacy report field measured from completion.
        now = time.monotonic()
        return {t.name: (None if t.name not in self.completed else
                         round(now - self.completed[t.name][1], 2)) for t in self.threads}

    def snapshot(self, mode, observed=(), ready=True):
        coverage = capabilities(mode, observed, ready, bool(self.evidence))
        tracker = getattr(self.evidence, "health", None)
        if tracker is None:
            return "", dict(coverage=coverage)
        rows = tracker.snapshot(self.unfinished)
        coverage["diagnostics"] = diagnostics.capability(rows)
        return " | " + diagnostics.summary(rows), dict(coverage=coverage, diagnostic_reads=rows)

    def close(self):
        self.stop.set()
        deadline = time.monotonic() + 1
        for thread in self.threads:
            thread.join(timeout=max(0, deadline - time.monotonic()))
            if thread.is_alive() or thread.name in self.backlog:
                self.unfinished.add(thread.name)
                self.send("GAP", "Monitor", f"{thread.name} scan incomplete at stop", gap_scope="evidence")


@contextmanager
def interrupts(ready):
    requested = False

    def interrupt(signum, frame):
        nonlocal requested
        if not ready() or requested:
            raise KeyboardInterrupt
        requested = True

    if threading.current_thread() is not threading.main_thread():
        yield lambda: False
        return
    previous = signal.signal(signal.SIGINT, interrupt)
    try:
        yield lambda: requested
    finally:
        signal.signal(signal.SIGINT, previous)


def watch(monitor, evidence, args, sampled, select_mode):
    if args.backend == "sampled":
        select_mode("sampled")
        return sampled(monitor, evidence, args.seconds)
    readers = Readers(evidence, monitor.send)
    flows = Flows(monitor, args.include_local)
    ready = completed = False
    start = last_health = time.monotonic()
    last_pulse = None
    observed = set()
    try:
        source = helper(tools=args.tools) if getattr(args, "tools", None) else helper()
        with source as process, monitor.interrupts(lambda: ready) as stopping, \
                buffered(stream(process, args.seconds, stopping)) as events:
            for row in events:
                if row["kind"] in ("lag", "caught_up"):
                    slow_output = row["kind"] == "lag"
                    monitor.send("GAP" if slow_output else "RECOVER", "Monitor",
                                 "Output delayed over 500 ms" if slow_output else "Output caught up",
                                 pending_events=row["pending"], queue_delay_ms=round(1000 * row["seconds"]))
                    continue
                observed.update(observed_features(row))
                if row["kind"] == "pulse":
                    current = time.monotonic()
                    last_pulse = row["at"]
                    monitor.pulse()
                    readers.check_freshness()
                    if current - last_health >= 30:
                        suffix, snapshot = readers.snapshot("events", observed)
                        monitor.send("STATUS", "Monitor", f"Events active | {len(flows.active)} tracked{suffix}",
                                     **snapshot, evidence_scan_age_s=readers.health(), last_heartbeat=last_pulse,
                                     losses=dict(monitor.losses), interval=flows.interval)
                        last_health = current
                if row["kind"] == "pulse" and not ready:
                    ready = True
                    monitor.send("STATUS", "Monitor", "LIVE events | TCP + UDP IPv4/IPv6 | "
                                 "short flows enabled | TLS fields hidden | Ctrl+C stops",
                                 coverage=capabilities("events", observed, True, bool(evidence)),
                                 receive_buffer_bytes=row.get("buffer") or None,
                                 system_delivery_counters=row.get("hostFailures") is not None,
                                 ready_ms=round((time.monotonic() - start) * 1000))
                    readers.start()
                flows.accept(row)
        completed = True
    except Unavailable as exc:
        monitor.send("GAP", "Monitor", str(exc), last_heartbeat=last_pulse)
        if ready or args.backend == "events" or args.include_local or flows.active:
            raise
        monitor.send("GAP", "Monitor", "Falling back to 1s sampling, short connections can be missed")
        select_mode("sampled")
        return sampled(monitor, evidence, args.seconds)
    except KeyboardInterrupt:
        if ready:
            monitor.send("GAP", "Monitor", "Forced stop, final events may be missing")
        raise
    finally:
        readers.close()
        if ready:
            suffix, snapshot = readers.snapshot("events", observed)
            if not completed:
                snapshot["coverage"]["collector"] = dict(status="unavailable", reason="interrupted watch")
            monitor.send("STATUS", "Monitor",
                         f"{flows.counts['first']:,} observed flows with peers | "
                         f"{flows.counts['unknown']:,} unknown destinations | {len(flows.active):,} "
                         f"still tracked | {time.monotonic() - start:.1f}s elapsed{suffix}",
                         **snapshot,
                         counts=dict(flows.counts), active=len(flows.active),
                         last_heartbeat=last_pulse, interval=flows.interval,
                         late_first_sightings=flows.late_flows,
                         system_delivery_failures=dict(flows.host_failures),
                         sources_without_metadata=flows.undescribed,
                         losses=dict(monitor.losses), evidence_scan_age_s=readers.health())


def probe(requested, require_local=False, diagnostics=True):
    observed = set()
    mode = "sampled" if requested == "sampled" else "events"
    if mode == "events":
        try:
            with helper() as process:
                for item in stream(process):
                    observed.update(observed_features(item))
                    if item["kind"] == "pulse":
                        print("Helper receive buffer", item.get("buffer") or "unknown", "bytes")
                        counters = "available" if item.get("hostFailures") is not None else "unavailable"
                        print("System delivery counters", counters, "(all listeners)")
                        break
        except (Unavailable, OSError) as exc:
            status = "permission denied" if isinstance(exc, PermissionError) else "unavailable"
            message = str(exc) if isinstance(exc, Unavailable) else type(exc).__name__
            print(f"Events {status} ({message})")
            if requested == "events" or require_local:
                return 1
            mode = "sampled"
    if mode == "sampled":
        try:
            probe_sampled()
        except (ImportError, OSError, ValueError, Unavailable) as exc:
            status = "permission denied" if isinstance(exc, PermissionError) else "unavailable"
            message = str(exc) if isinstance(exc, Unavailable) else type(exc).__name__
            print(f"Sampled {status} ({message})")
            return 1
    print("Selected", mode, "| observations during this probe only")
    for key, value in capabilities(mode, observed, True, diagnostics).items():
        print(f"{key:<19} {value['status']:<14} {value['reason']}")
    return 0
