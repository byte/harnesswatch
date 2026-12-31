"""Send through one connected UDP socket to two alternating loopback receivers."""
from contextlib import ExitStack
import socket

from eventsource import helper, stream
from flows import Flows
from harnesswatch import Monitor


def run(family, host, inject_gap=False):
    events = []
    monitor = Monitor(lambda kind, app, detail, **data: events.append((kind, data)))
    flows = Flows(monitor, include_local=True)
    with ExitStack() as stack:
        def bound():
            sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            sock.bind((host, 0))
            sock.settimeout(2)
            return sock

        a, b, sender = bound(), bound(), bound()
        local = sender.getsockname()[1]
        sent = 0
        sizes = [5, 7, 11]
        confirmed = []
        shifted = False
        proc = stack.enter_context(helper(test=True))
        for event in stream(proc, 12):
            kind = event["kind"]
            if kind == "flow" and event["local"] != local:
                continue
            if inject_gap:
                # Change only the uptime measurement at the second real send.
                # Leave the system clocks, event order and all socket data alone.
                if kind == "flow" and event["tx"] == sum(sizes[:2]):
                    shifted = True
                if shifted and "uptimeMs" in event:
                    event = dict(event, uptimeMs=event["uptimeMs"] - 6000)
            flows.accept(event)
            if kind != "pulse":
                continue
            observations = sum(k == "FIRST" for k, _ in events)
            if sent < len(sizes) and observations == sent:
                receiver = (a, b, a)[sent]
                sender.connect(receiver.getsockname())
                sender.send(b"x" * sizes[sent])
                data, address = receiver.recvfrom(128)
                if address[1] != local or data != b"x" * sizes[sent]:
                    raise RuntimeError("receiver mismatch")
                confirmed.append(len(data))
                sent += 1
            elif observations == len(sizes):
                sender.close()
                if not flows.active:
                    break
    first = [r for k, r in events if k == "FIRST"]
    changes = [r for k, r in events if k == "TRANSFER" and "next_flow" in r]
    initial = sum(monitor.initial.values())
    growth = sum(monitor.traffic.values())
    print(f"{family.name} | received {confirmed} | initial {initial} | growth {growth}"
          f" | injected clock gap {inject_gap} | intervals {flows.interval}")
    expected = sizes[2:] if inject_gap else sizes[1:]
    if inject_gap:
        gaps = [d for k, d in events if k == "GAP" and "sleep_change_ms" in d]
        if (len(gaps) != 1 or abs(gaps[0]["sleep_change_ms"] - 6000) > 10
                or [r["interval"] for r in first] != [1, 2, 2]):
            raise RuntimeError("clock gap did not precede next socket observation")
    if (confirmed != sizes or len(first) != 3 or growth != sum(expected)
            or initial != sizes[0] + (sum(sizes[:2]) if inject_gap else 0)
            or [r["sent_delta"] for r in changes] != expected
            or any("ip" in r or "flow" in r for r in changes)
            or flows.active or flows.udp_previous or monitor.losses):
        print("first", len(first), "changes", [r["sent_delta"] for r in changes],
              "still active", len(flows.active), "retained", len(flows.udp_previous),
              "losses", dict(monitor.losses))
        raise RuntimeError("incomplete UDP counter reconciliation")


if __name__ == "__main__":
    run(socket.AF_INET, "127.0.0.1")
    run(socket.AF_INET6, "::1")
    run(socket.AF_INET, "127.0.0.1", inject_gap=True)
