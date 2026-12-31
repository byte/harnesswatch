"""Explicit collector selection and runtime coverage reporting."""
import threading
import time

from eventsource import helper, stream, Unavailable
from flows import Flows


def capabilities(mode):
    native = mode == "events"
    live = native or mode == "sampled"
    info = {
        "owner": "kernel path, inferred family" if live else "name-only or unknown",
        "direction": "TCP only when reported" if native else "unknown",
        "lifecycle": "source events, TCP states when reported" if native else "sampled" if live else "unavailable",
        "protocol": "TCP and UDP, IPv4 and IPv6" if live else "offline",
        "udp": "unconnected peer may be unknown, 60s idle expiry" if native else "sampled" if live else "offline",
        "bytes": "socket counters when available",
        "hostname": "unknown, historical hints only",
        "diagnostics": "separate local evidence, freshness varies",
        "hold/deny/retry/terminate": "unavailable, observation only",
        "inspection": "local traces only, no TLS decryption",
    }
    return info


class Readers:
    def __init__(self, evidence, send):
        self.stop = threading.Event()
        self.threads = []
        self.send = send
        self.evidence = evidence
        self.completed = {}
        self.started = None

    def start(self):
        self.started = time.monotonic()
        if self.evidence:
            self.send("STATUS", "Monitor", "Reading local history alongside live traffic")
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
                reader()
                self.completed[reader.__name__] = time.monotonic()
            except Exception as exc:
                if not failed:
                    self.send("GAP", "Monitor", f"{reader.__name__} failed ({type(exc).__name__})")
                failed = True
            else:
                if failed:
                    self.send("RECOVER", "Monitor", f"{reader.__name__} resumed")
                failed = False
            if self.stop.wait(max(1, 10 - (time.monotonic() - before))):
                return

    def health(self):
        now = time.monotonic()
        return {t.name: (None if t.name not in self.completed else
                         round(now - self.completed[t.name], 2)) for t in self.threads}

    def close(self):
        self.stop.set()
        deadline = time.monotonic() + 1
        for thread in self.threads:
            thread.join(timeout=max(0, deadline - time.monotonic()))
            if thread.is_alive():
                self.send("GAP", "Monitor", f"{thread.name} scan incomplete at stop")


def watch(monitor, evidence, args, sampled, select_mode):
    if args.backend == "sampled":
        select_mode("sampled")
        return sampled(monitor, evidence, args.seconds)
    readers = Readers(evidence, monitor.send)
    flows = Flows(monitor, args.include_local)
    ready = False
    start = last_health = time.monotonic()
    last_pulse = None
    last_offset = time.time() - start
    slow = set()
    try:
        with helper() as process:
            for row in stream(process, args.seconds):
                if row["kind"] == "pulse":
                    current = time.monotonic()
                    offset = time.time() - current
                    if abs(offset - last_offset) > 3:
                        flows.reset("clock jump or resume")
                    last_offset = offset
                    last_pulse = row["at"]
                    ages = readers.health()
                    late = {k for k, age in ages.items()
                            if (age if age is not None else current - readers.started) > 15}
                    for name in late - slow:
                        monitor.send("GAP", "Monitor", f"{name} scan overdue, evidence may be stale")
                    for name in slow - late:
                        monitor.send("RECOVER", "Monitor", f"{name} scan completed")
                    slow = late
                    if current - last_health >= 30:
                        monitor.send("STATUS", "Monitor", f"Events active | {len(flows.active)} tracked",
                                     evidence_scan_age_s=ages, last_heartbeat=last_pulse,
                                     losses=dict(monitor.losses), interval=flows.interval)
                        last_health = current
                if row["kind"] == "pulse" and not ready:
                    ready = True
                    monitor.send("STATUS", "Monitor", "LIVE events | TCP + UDP IPv4/IPv6 | "
                                 "short flows enabled | TLS fields hidden | Ctrl+C stops",
                                 receive_buffer_bytes=row.get("buffer") or None,
                                 system_delivery_counters=row.get("hostFailures") is not None,
                                 ready_ms=round((time.monotonic() - start) * 1000))
                    readers.start()
                flows.accept(row)
    except Unavailable as exc:
        monitor.send("GAP", "Monitor", str(exc), last_heartbeat=last_pulse)
        if ready or args.backend == "events" or args.include_local or flows.active:
            raise
        monitor.send("GAP", "Monitor", "Falling back to 1s sampling, short connections can be missed")
        select_mode("sampled")
        return sampled(monitor, evidence, args.seconds)
    except KeyboardInterrupt:
        if not ready:
            raise
    finally:
        readers.close()
        if ready:
            monitor.send("STATUS", "Monitor",
                         f"{flows.counts['first']:,} observed flows with peers | "
                         f"{flows.counts['unknown']:,} unknown destinations | {len(flows.active):,} "
                         f"still tracked | {time.monotonic() - start:.1f}s elapsed",
                         counts=dict(flows.counts), active=len(flows.active),
                         last_heartbeat=last_pulse, interval=flows.interval,
                         late_first_sightings=flows.late_flows,
                         system_delivery_failures=dict(flows.host_failures),
                         sources_without_metadata=flows.undescribed,
                         losses=dict(monitor.losses), evidence_scan_age_s=readers.health())


def probe(requested):
    mode = "sampled" if requested == "sampled" else "events"
    if mode == "events":
        try:
            with helper() as process:
                for item in stream(process):
                    if item["kind"] == "pulse":
                        print("Helper receive buffer", item.get("buffer") or "unknown", "bytes")
                        counters = "available" if item.get("hostFailures") is not None else "unavailable"
                        print("System delivery counters", counters, "(all listeners)")
                        break
        except Unavailable as exc:
            print(f"Events unavailable ({exc})")
            if requested == "events":
                return 1
            mode = "sampled"
    print("Selected", mode, "(sampling requires nettop access)" if mode == "sampled" else "(heartbeat received)")
    for key, value in capabilities(mode).items():
        print(f"{key:<28} {value}")
    return 0
