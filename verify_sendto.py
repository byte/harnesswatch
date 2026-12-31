"""Verify socket accounting when UDP destinations change without a connect."""
from contextlib import ExitStack
import socket

from eventsource import helper, stream
from flows import Flows
from harnesswatch import Monitor


def run():
    with ExitStack() as stack:
        def endpoint(family, bind=None):
            sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            if bind:
                sock.bind((bind, 0))
            sock.settimeout(2)
            return sock

        cases = []
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            a, b = endpoint(family, host), endpoint(family, host)
            for mode in ("unbound", "bound", "connected"):
                sender = endpoint(family, None if mode == "unbound" else host)
                cases.append((family.name, mode, sender, a, b))
        records = []
        monitor = Monitor(lambda k, app, d, **f: records.append((k, f)))
        flows = Flows(monitor, include_local=True)
        observer = stack.enter_context(helper(test=True))
        sizes = [5, 7, 11]
        sent = 0
        latest = {}
        seen = {i: [] for i in range(len(cases))}
        for row in stream(observer, 12):
            if row["kind"] == "flow":
                for i, (_, _, sender, a, b) in enumerate(cases):
                    if row["local"] and sender.getsockname()[1] == row["local"]:
                        addr = {a.getsockname()[1]: "A", b.getsockname()[1]: "B", 0: "unknown"}
                        latest[i] = row["tx"], addr.get(row["port"], "unexpected")
                        flows.accept(row)
                        break
            elif row["kind"] == "gap":
                raise RuntimeError("collector gap during UDP check")
            elif row["kind"] == "pulse":
                if sent:
                    if len(latest) != len(cases) or any(n != sum(sizes[:sent]) for n, _ in latest.values()):
                        continue
                    for i, (_, peer) in latest.items():
                        seen[i].append(peer)
                if sent == len(sizes):
                    break
                for _, mode, sender, a, b in cases:
                    receiver = b if sent else a
                    data = b"H" * sizes[sent]
                    if mode == "connected":
                        sender.connect(receiver.getsockname())
                        sender.send(data)
                    else:
                        sender.sendto(data, receiver.getsockname())
                    packet, origin = receiver.recvfrom(32)
                    if packet != data or origin[1] != sender.getsockname()[1]:
                        raise RuntimeError("receiver mismatch")
                if len({s.getsockname()[1] for _, _, s, _, _ in cases}) != len(cases):
                    raise RuntimeError("ambiguous local ports")
                sent += 1
        print("Receiver-confirmed order A B B | bytes 5 7 11")
        for i, (family, mode, *_) in enumerate(cases):
            print(family, mode, "reported addresses", seen[i])
            if (len(seen[i]) != len(sizes) or "unexpected" in seen[i] or
                    (mode == "connected" and seen[i] != ["A", "B", "B"])):
                raise RuntimeError("missing counters or connected endpoint mismatch")
        growth = [r for k, r in records if k == "TRANSFER"]
        if (not growth or any("ip" in r or "port" in r or r.get("counter_scope") != "socket"
                              or r.get("destination_known") is not False for r in growth)):
            raise RuntimeError("ambiguous datagram attributed to a peer")
        print("Socket changes without datagram attribution", len(growth))
        monitor.summary()
        missing = [r for kind, r in records if kind == "STATUS" and r.get("socket_peer_missing")]
        if len(missing) > 1 or any("ip" in r or "port" in r for r in missing):
            raise RuntimeError("ambiguous UDP summary")
        missing_bytes = sum((r["initial_sent"] or 0) + (r["sent_growth"] or 0) for r in missing)
        visible_bytes = sum(monitor.initial.values()) + sum(monitor.traffic.values())
        # Only these controlled sockets have known zero starting counters.
        if missing_bytes + visible_bytes != len(cases) * sum(sizes):
            raise RuntimeError("socket observations do not reconcile with receiver bytes")
        print("Receiver bytes on sockets with a reported peer", visible_bytes,
              "without a reported peer", missing_bytes)


if __name__ == "__main__":
    run()
