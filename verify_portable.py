"""Opt-in native sampler check with real loopback clients, never vendor traffic."""
import argparse
from contextlib import ExitStack, contextmanager
import os
import socket
import sys
import time


@contextmanager
def selected(platform, *, windows_events=False):
    # In this standalone verifier only, scope the production snapshot to
    # the interpreter. Use the regular local-peer option. Never substitute records
    # nor grant the CLI an option to assign these clients to a vendor.
    if platform == "linux":
        import linuxwatch as adapter
        image = os.readlink("/proc/self/exe")

        def match(path):
            if path == image:
                return "verifier"

        key = "candidate"
    elif platform == "win32":
        import windowswatch as adapter
        images = {os.path.normcase(sys.executable)}
        if windows_events:
            import ctypes as c
            native = c.create_unicode_buffer(32768)
            size = adapter.DWORD(len(native))
            adapter.check(adapter.Tables().image(adapter.PTR(-1), 1, native, c.byref(size)))
            images.add(os.path.normcase(native.value))

        def match(path):
            if os.path.normcase(path) in images:
                return "verifier"

        key = "identify"
    else:
        raise RuntimeError("native Linux or Windows required")

    classifier = getattr(adapter, key)
    try:
        setattr(adapter, key, match)
        yield lambda: adapter.snapshot(include_local=True)
    finally:
        setattr(adapter, key, classifier)


def check(family, kind, attempts, snapshot):
    addr = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    tcp = kind == socket.SOCK_STREAM
    proto = ("tcp" if tcp else "udp") + ("6" if family == socket.AF_INET6 else "4")
    with ExitStack() as stack:
        receiver = stack.enter_context(socket.socket(family, kind))
        receiver.settimeout(2)
        receiver.bind((addr, 0))
        target = receiver.getsockname()[:2]
        if tcp:
            receiver.listen()
        seen = set()
        connections = {}

        def observe():
            readings, identities = {}, {}
            if snapshot is None:
                return readings, identities
            result = snapshot()
            if result.protocols.get(proto) != "sampled":
                raise RuntimeError("table unavailable")
            for row in result.rows:
                app, identity, protocol, local, peer, _ = row
                if (identity[0] == os.getpid() and app == "verifier"
                        and protocol == proto and peer == target):
                    port = local[0][1] if sys.platform == "linux" else local[1]
                    seen.add(port)
                    if row in result.socket_ids:
                        identities[port] = result.socket_ids[row]
                    if row in result.counters:
                        readings[port] = result.counters[row]
            return readings, identities

        def send(lifetime):
            client = lifetime.enter_context(socket.socket(family, kind))
            client.settimeout(2)
            client.connect(target)
            client.sendall(b"x")
            if tcp:
                remote, origin = receiver.accept()
                lifetime.enter_context(remote)
                remote.settimeout(2)
                data = remote.recv(1)
                if lifetime is stack:
                    connections[origin[1]] = client, remote
            else:
                data, origin = receiver.recvfrom(16)
            if origin[:2] != client.getsockname()[:2] or data != b"x":
                raise RuntimeError("receiver mismatch")
            return origin[1]

        held = {send(stack) for _ in range(attempts)}
        def receive_exact(sock, size):
            data = b""
            while len(data) < size:
                chunk = sock.recv(size - len(data))
                if not chunk:
                    raise RuntimeError("incomplete TCP test")
                data += chunk
            return data

        before, initial_ids = observe()
        for client, remote in connections.values():
            client.sendall(b"hw")
            if receive_exact(remote, 2) != b"hw":
                raise RuntimeError("second send mismatch")
            remote.sendall(b"ack")
            if receive_exact(client, 3) != b"ack":
                raise RuntimeError("reply mismatch")
        started = time.monotonic()
        short = set()
        for _ in range(attempts):
            with ExitStack() as temporary:
                short.add(send(temporary))
        elapsed = time.monotonic() - started
        if len(held | short) != 2 * attempts:
            raise RuntimeError("port reuse, inconclusive")
        after, final_ids = observe()
        print(f"{proto} received {2*attempts} | short batch {elapsed*1000:.1f} ms")
        if snapshot is not None:
            print(f"  held matched {len(held & seen)}/{attempts} | between samples missed "
                  f"{len(short - seen)}/{attempts} | unexpected {len(seen - held - short)}")
            if not held <= seen or seen - held - short:
                return 1
            if tcp:
                if sys.platform == "win32":
                    both = held & initial_ids.keys() & final_ids.keys()
                    stable = sum(initial_ids[p] == final_ids[p] for p in both)
                    print(f"  Windows stable bind times {stable}/{attempts}")
                    if stable != len(both):
                        return 1
                comparable = held & before.keys() & after.keys()
                valid = sum(before[p][1:] == (0, 1) and after[p] == (before[p][0], 3, 3)
                            for p in comparable)
                source = "Windows EStats" if sys.platform == "win32" else "TCP_INFO"
                print(f"  {source} initial and growth verified {valid}/{attempts}")
                if valid != len(comparable):
                    return 1
                if valid != attempts:
                    return 2
        return 0


def check_bindings(family, snapshot):
    """Compare idle and active unconnected UDP sockets against the same receiver."""
    addr = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    proto = "udp6" if family == socket.AF_INET6 else "udp4"
    with socket.socket(family, socket.SOCK_DGRAM) as receiver:
        receiver.bind((addr, 0))
        receiver.settimeout(2)
        target = receiver.getsockname()[:2]

        def count():
            if snapshot is None:
                return
            result = snapshot()
            if result.binding_status.get(proto) != "sampled":
                raise RuntimeError("binding table unavailable")
            if any(identity[0] == os.getpid() and protocol == proto and peer == target
                   for _, identity, protocol, _, peer, _ in result.rows):
                raise RuntimeError("unconnected sender assigned a peer")
            return result.bindings["verifier", os.getpid(), proto]

        baseline = count()
        with socket.socket(family, socket.SOCK_DGRAM) as client:
            client.bind((addr, 0))
            idle = count()
            client.sendto(b"x", target)
            data, origin = receiver.recvfrom(2)
            if data != b"x" or origin[:2] != client.getsockname()[:2]:
                raise RuntimeError("unconnected UDP sender mismatch")
            active = count()
        print(f"{proto} unconnected send received")
        if snapshot is not None:
            if not baseline or (idle, active, count()) != (baseline + 1, baseline + 1, baseline):
                raise RuntimeError("binding count mismatch")
            print("  idle and active bindings indistinguishable, no destination assigned")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=int, choices=range(1, 65), metavar="1..64", default=8)
    parser.add_argument("--receiver-only", action="store_true", help="check traffic generator only")
    args = parser.parse_args()
    with ExitStack() as stack:
        if args.receiver_only:
            print("Receiver only | no collector evidence")
            snapshot = None
        elif sys.platform in ("linux", "win32"):
            print("Controlled verifier PID and loopback only | no vendor qualification")
            snapshot = stack.enter_context(selected(sys.platform))
        else:
            parser.error("run on native Linux or Windows")
        results = []
        kinds = [socket.SOCK_STREAM]
        if sys.platform != "win32" or args.receiver_only:
            kinds.append(socket.SOCK_DGRAM)
        for family in (socket.AF_INET, socket.AF_INET6):
            for kind in kinds:
                try:
                    results.append(check(family, kind, args.attempts, snapshot))
                except (OSError, ValueError, RuntimeError) as exc:
                    print(f"INCONCLUSIVE {family.name} {kind.name} {type(exc).__name__}")
                    results.append(1)
            try:
                results.append(check_bindings(family, snapshot))
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"INCONCLUSIVE {family.name} UDP bindings {type(exc).__name__}")
                results.append(1)
        return 1 if 1 in results else max(results)


if __name__ == "__main__":
    sys.exit(main())
