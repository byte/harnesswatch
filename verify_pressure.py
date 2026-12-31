"""Exercise native pipe pressure with real connected loopback UDP sockets."""
import argparse
from collections import Counter
import socket
import sys
import time

from eventsource import helper, stream


def measure(attempts, pause=0.25):
    with helper(test=True) as proc, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.settimeout(2)
        receiver.bind(("127.0.0.1", 0))
        target = receiver.getsockname()
        events = stream(proc)
        for row in events:
            if row["kind"] == "pulse":
                break
        # Stall only this observer's pipe. Other kernel listeners keep running.
        confirmed = Counter()
        start = time.monotonic()
        for _ in range(attempts):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.connect(target)
                sender.send(b"H")
                data, peer = receiver.recvfrom(2)
                if data != b"H" or peer != sender.getsockname():
                    raise RuntimeError("unexpected datagram")
                confirmed[peer[1]] += 1
        time.sleep(pause)
        resume = time.monotonic()
        cutoff = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        sources = {}
        ends = set()
        gaps = drops = late = 0
        for row in events:
            if row["kind"] == "pulse":
                drops = row["dropped"]
                if row["refreshBeganNs"] >= cutoff:
                    break
            if row["kind"] == "gap":
                if row["reason"] == "sequence":
                    gaps += row["count"]
                else:
                    late += row["count"]
            if row["kind"] == "end":
                ends.add(row["id"])
            if (row["kind"] == "flow" and row["proto"] == "UDP"
                    and (row["ip"], row["port"]) == target):
                sources[row["id"]] = row["local"]
        recovered = time.monotonic() - resume
        missing = confirmed - Counter(sources.values())
        extras = Counter(sources.values()) - confirmed
        print(f"paused {resume - start:.3f}s | confirmed {attempts} | "
              f"missing {sum(missing.values())} | extra {sum(extras.values())} | "
              f"ends {len(ends.intersection(sources))} | sequence gaps {gaps} | "
              f"dropped {drops} | other warnings {late} | recovery {recovered:.3f}s")
        if recovered > 10 or extras:
            return 1
        if drops or gaps:
            return 2 if drops and gaps else 1
        if missing or not ends.issuperset(sources):
            return 1
        return 2 if late else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=int, default=1000)
    parser.add_argument("--pause", type=float, default=0.25,
                        help="seconds to keep the reader paused after the last send")
    args = parser.parse_args()
    if not 0 <= args.pause <= 10:
        parser.error("choose 0 to 10 seconds")
    if not 1 <= args.attempts <= 10000:
        parser.error("choose 1 to 10000 attempts")
    sys.exit(measure(args.attempts, args.pause))
