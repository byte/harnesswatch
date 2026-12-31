"""Opt-in native sampler check with real loopback clients, never vendor traffic."""
import argparse
from contextlib import ExitStack, contextmanager
import ipaddress
import os
import socket
import sys
import time


@contextmanager
def selected(platform):
    # In this standalone verifier only, scope the production snapshot to
    # the interpreter and loopback. Neither substitute any socket records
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
        image = os.path.normcase(sys.executable)

        def match(path):
            if os.path.normcase(path) == image:
                return "verifier"

        key = "identify"
    else:
        raise RuntimeError("native Linux or Windows required")

    def loopback(address, port):
        addr = ipaddress.ip_address(address)
        if addr.is_loopback and port:
            return str(addr), port

    classifier, address_filter = getattr(adapter, key), adapter.public
    try:
        setattr(adapter, key, match)
        adapter.public = loopback
        yield adapter.snapshot
    finally:
        setattr(adapter, key, classifier)
        adapter.public = address_filter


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

        def observe():
            if snapshot is None:
                return
            result = snapshot()
            if result.protocols.get(proto) != "sampled":
                raise RuntimeError("table unavailable")
            for app, identity, protocol, local, peer, _ in result.rows:
                if (identity[0] == os.getpid() and app == "verifier"
                        and protocol == proto and peer == target):
                    seen.add(local[0][1] if sys.platform == "linux" else local[1])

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
            else:
                data, origin = receiver.recvfrom(16)
            if origin[:2] != client.getsockname()[:2] or data != b"x":
                raise RuntimeError("receiver mismatch")
            return origin[1]

        held = {send(stack) for _ in range(attempts)}
        observe()
        started = time.monotonic()
        short = set()
        for _ in range(attempts):
            with ExitStack() as temporary:
                short.add(send(temporary))
        elapsed = time.monotonic() - started
        if len(held | short) != 2 * attempts:
            raise RuntimeError("port reuse, inconclusive")
        observe()
        print(f"{proto} received {2*attempts} | short batch {elapsed*1000:.1f} ms")
        if snapshot is not None:
            print(f"  held matched {len(held & seen)}/{attempts} | between samples missed "
                  f"{len(short - seen)}/{attempts} | unexpected {len(seen - held - short)}")
            return int(not held <= seen or bool(seen - held - short))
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
        failures = 0
        kinds = [socket.SOCK_STREAM]
        if sys.platform != "win32" or args.receiver_only:
            kinds.append(socket.SOCK_DGRAM)
        for family in (socket.AF_INET, socket.AF_INET6):
            for kind in kinds:
                try:
                    failures += check(family, kind, args.attempts, snapshot)
                except (OSError, ValueError, RuntimeError) as exc:
                    print(f"INCONCLUSIVE {family.name} {kind.name} {type(exc).__name__}")
                    failures += 1
        return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
