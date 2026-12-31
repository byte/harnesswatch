"""Run the one-minute macOS UDP stress gate against the native flow engine."""
from collections import Counter
import os
import resource
import socket
import sys
import threading
import time

from eventsource import buffered, helper, stream
from flows import Flows
from harnesswatch import Monitor


COUNT = 60000
RATE = 1000


def run():
    confirmed = Counter()
    observed = Counter()
    kinds = Counter()
    notices = Counter()
    errors = []
    finished = threading.Event()
    cancel = threading.Event()
    duration = drain = last = None
    peak = longest = 0
    load = os.getloadavg()[0]

    def emit(kind, app, detail, **fields):
        kinds[kind] += 1
        if kind == "FIRST":
            observed[fields.get("local_port")] += 1
        elif kind == "GAP":
            # Never surface raw OS text, names or addresses in benchmark output.
            notices["late sighting" if "Peer first seen" in detail else "other"] += 1

    def send(receiver):
        nonlocal duration, end, cutoff
        try:
            target = receiver.getsockname()
            start = time.monotonic()
            for i in range(COUNT):
                if cancel.is_set():
                    return
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.connect(target)
                    sender.send(b"H")
                    data, addr = receiver.recvfrom(2)
                    if data != b"H" or addr != sender.getsockname():
                        raise RuntimeError("unexpected receiver data")
                    confirmed[addr[1]] += 1
                if i % 5 == 4:
                    remaining = start + (i + 1) / RATE - time.monotonic()
                    if remaining > 0:
                        time.sleep(remaining)
            end = time.monotonic()
            duration = end - start
            cutoff = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        except Exception as exc:
            errors.append(exc)
        finally:
            finished.set()

    end = cutoff = None
    monitor = Monitor(emit)
    flows = Flows(monitor, include_local=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(3)
        producer = threading.Thread(target=send, args=(receiver,))
        try:
            with helper(test=True) as proc, buffered(stream(proc, 140)) as events:
                for event in events:
                    if event["kind"] in ("lag", "caught_up"):
                        notices[event["kind"]] += 1
                        continue
                    flows.accept(event)
                    peak = max(peak, len(flows.active))
                    if event["kind"] != "pulse":
                        continue
                    now = time.monotonic()
                    load = max(load, os.getloadavg()[0])
                    if last is None:
                        producer.start()
                    else:
                        longest = max(longest, now - last)
                    last = now
                    if finished.is_set():
                        if errors:
                            raise errors[0]
                        if event["refreshBeganNs"] >= cutoff and not flows.active:
                            drain = now - end
                            break
                        if now - end > 10:
                            break
        finally:
            cancel.set()
            if producer.ident is not None:
                producer.join()
    if not duration:
        raise RuntimeError("load generator did not finish")
    initial = sum(monitor.initial.values())
    growth = sum(monitor.traffic.values())
    print(f"confirmed {sum(confirmed.values())} | {duration:.3f}s | {COUNT / duration:.2f}/s "
          f"| peak 1-minute load {load:.2f} | longest heartbeat {longest:.3f}s")
    print("events", dict(kinds), "notices", dict(notices), "loss", dict(monitor.losses),
          "system failures", dict(flows.host_failures))
    print("unmatched", sum((confirmed - observed).values()), "extra", sum((observed - confirmed).values()),
          "initial", initial, "growth", growth, "remaining", len(flows.active), "peak", peak,
          "recovery s", round(drain, 3) if drain is not None else "unknown")
    for label, who in (("driver", resource.RUSAGE_SELF), ("child", resource.RUSAGE_CHILDREN)):
        print(label, "peak MiB", round(resource.getrusage(who).ru_maxrss / 1048576, 2))
    if (observed != confirmed or sum(confirmed.values()) != COUNT or kinds["END"] != COUNT
            or initial + growth != COUNT or monitor.discontinuities or monitor.losses
            or flows.udp_previous or monitor.sockets or drain is None or drain > 10
            or duration > COUNT / RATE + 0.1 or longest > 5):
        return 1
    return 2 if notices or flows.host_failures else 0


if __name__ == "__main__":
    sys.exit(run())
