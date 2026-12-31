"""Send through one connected UDP socket to two alternating loopback receivers."""
from contextlib import ExitStack
import socket

from eventsource import helper, stream
from flows import Flows
from harnesswatch import Monitor


def run(family, host):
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
        proc = stack.enter_context(helper(test=True))
        for event in stream(proc, 12):
            kind = event["kind"]
            if kind == "flow" and event["local"] != local:
                continue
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
    print(f"{family.name} | received {confirmed} | initial {initial} | growth {growth}")
    if (confirmed != sizes or len(first) != 3 or initial != sizes[0] or growth != sum(sizes[1:])
            or [r["sent_delta"] for r in changes] != sizes[1:]
            or any("ip" in r or "flow" in r for r in changes)
            or flows.active or flows.udp_previous or monitor.losses):
        raise RuntimeError("incomplete UDP counter reconciliation")


if __name__ == "__main__":
    run(socket.AF_INET, "127.0.0.1")
    run(socket.AF_INET6, "::1")
