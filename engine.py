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

    def start(self):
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
    start = time.monotonic()
    try:
        with helper() as process:
            for row in stream(process, args.seconds):
                if row["kind"] == "pulse" and not ready:
                    ready = True
                    monitor.send("STATUS", "Monitor", "LIVE events | TCP + UDP IPv4/IPv6 | "
                                 "short flows enabled | TLS fields hidden | Ctrl+C stops",
                                 ready_ms=round((time.monotonic() - start) * 1000))
                    readers.start()
                flows.accept(row)
    except Unavailable as exc:
        monitor.send("GAP", "Monitor", str(exc))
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
                         f"{flows.counts['first']:,} observed flows | {len(flows.active):,} "
                         f"still tracked | {time.monotonic() - start:.1f}s elapsed",
                         counts=dict(flows.counts), active=len(flows.active))


def probe(requested):
    mode = "sampled" if requested == "sampled" else "events"
    if mode == "events":
        try:
            with helper() as process:
                for item in stream(process):
                    if item["kind"] == "pulse":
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
