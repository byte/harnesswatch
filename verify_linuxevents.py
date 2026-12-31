"""Opt-in Linux loopback test. A private copy of Python plays a named client."""
import argparse
from collections import Counter
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

import engine
from harnesswatch import Monitor
import linuxevents
from verify_sampling import Trial


# The same executable, PID and open socket survive the exec. No harness is run.
REEXEC = """
import os, socket, sys, threading
sock = socket.socket(fileno=int(sys.argv[1]))
sock.send(b'a')
worker = threading.Thread(target=sock.send, args=(b'b',))
worker.start()
worker.join()
os.execv(sys.executable, [sys.executable, '-B', '-c',
         'import os,sys; os.write(int(sys.argv[1]), b"c")', sys.argv[1]])
"""


def identity(client):
    labels = []
    received = []
    gaps = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.connect(receiver.getsockname())
            endpoint = receiver.getsockname()[1], sender.getsockname()[1]

            def collect(kind, app, detail, **data):
                if kind == "STATUS" and detail.startswith("LIVE events"):
                    fd = sender.fileno()
                    subprocess.run([client, "-B", "-c", REEXEC, str(fd)], pass_fds=(fd,),
                                   check=True, timeout=4)
                    received.extend(receiver.recv(8) for _ in range(3))
                elif kind == "GAP":
                    gaps.append(kind)
                elif (app == "OpenCode" and kind == "TARGET" and data["protocol"] == "udp4"
                      and (data["port"], data["local_port"]) == endpoint):
                    owner = data["subject"]
                    labels.append((owner["process"], owner.get("cgroup_token")))

            linuxevents.watch(Monitor(collect, include_local=True), 2)
    complete = received == [b"a", b"b", b"c"] and len(labels) == 3
    threads = complete and labels[0] == labels[1]
    split = complete and labels[1][0] != labels[2][0]
    group = complete and all(g and g == labels[0][1] for _, g in labels)
    print("UDP received", len(received), "observed", len(labels), "same execution across threads", threads,
          "new execution after exec", split, "stable cgroup", group, "gaps", len(gaps))
    return int(not (threads and split and group and not gaps))


def exercise(attempts, rate):
    trial = Trial(attempts, rate)
    delays = []
    observed_bytes = Counter()
    reads = Counter()
    refused = {}
    tracked = {}
    established, closed = Counter(), Counter()
    gaps = 0

    def receive(kind, app, detail, **fields):
        nonlocal gaps
        if kind == "STATUS" and detail.startswith("LIVE events"):
            # Held but non-listening ports force genuine local TCP refusals.
            for (_, ip, port), listener in refused.items():
                with socket.socket(listener.family) as client:
                    client.settimeout(2)
                    try:
                        client.connect((ip, port))
                    except ConnectionRefusedError:
                        continue
                    raise RuntimeError("expected TCP refusal")
            trial.ready.set()
        if kind == "GAP":
            gaps += 1
        if kind in ("CONNECTED", "CLOSED") and app == "OpenCode":
            if fields["flow"] not in tracked:
                return
            peer, local = tracked[fields["flow"]]
            if peer != (fields["protocol"], fields["ip"], fields["port"]):
                raise RuntimeError("mismatched TCP state")
            counter = established if kind == "CONNECTED" else closed
            counter[peer[0], local] += 1
            return
        if kind not in ("TARGET", "TCP_IO") or app != "OpenCode":
            return
        proto, ip, port = fields["protocol"], fields["ip"], fields["port"]
        local = fields["local_port"]
        peer = proto, ip, port
        if (kind == "TARGET" and proto.startswith("tcp") and "flow" in fields
                and (peer in trial.targets or peer in refused)):
            if fields["flow"] in tracked:
                raise RuntimeError("duplicate TCP flow")
            tracked[fields["flow"]] = peer, None if peer in refused else local
        if peer in trial.targets:
            key = proto, local
            if kind == "TARGET":
                trial.observed[key] += 1
                delays.append(fields["kernel_delay_ms"])
                if proto.startswith("udp"):
                    observed_bytes[key] += fields.get("udp_attempted_bytes", 0)
            elif fields["operation"] == "write":
                observed_bytes[key] += fields["tcp_bytes"]
        # The controlled receiver runs in this same process. It reads
        # exactly one byte per TCP connection, in the reverse direction.
        if fields.get("operation") == "read" and (proto, ip, local) in trial.targets:
            reads[proto, port] += fields["tcp_bytes"]

    with ExitStack() as stack:
        trial.listen(stack)
        for (proto, ip, _), listener in trial.targets.items():
            if proto.startswith("tcp"):
                bound = stack.enter_context(socket.socket(listener.family))
                bound.bind((ip, 0))
                refused[proto, ip, bound.getsockname()[1]] = bound
        worker = threading.Thread(target=trial.sender, daemon=True)
        worker.start()
        try:
            linuxevents.watch(Monitor(receive, include_local=True), 4 + (attempts + rate - 1) // rate)
        finally:
            trial.stop.set()
            trial.ready.set()
            worker.join(3)
        if worker.is_alive() or trial.errors or not trial.last or len(trial.times) != 4 * attempts:
            print("Receiver check incomplete")
            return 2
    for proto, _, _ in trial.targets:
        keys = [k for k in trial.times if k[0] == proto]
        fast = [k for k in keys if trial.times[k] < .01]
        print(proto, "matched", sum(k in trial.observed for k in keys), "/", len(keys),
              "under 10 ms", sum(k in trial.observed for k in fast), "/", len(fast))
    duplicates = sum(n - 1 for n in trial.observed.values())
    extras = len(set(trial.observed) - trial.times.keys())
    missed = len(trial.times.keys() - trial.observed.keys())
    print("misses", missed, "duplicates", duplicates, "extras", extras, "gaps", gaps)
    expected = Counter({k: 1 for k in trial.times})
    expected_reads = Counter({k: 1 for k in trial.times if k[0].startswith("tcp")})
    print("TCP written and UDP attempted byte matches", sum(observed_bytes[k] == 1 for k in expected),
          "/", len(expected), "TCP read matches", sum(reads[k] == 1 for k in expected_reads),
          "/", len(expected_reads))
    expected_closed = expected_reads + Counter((proto, None) for proto, _, _ in refused)
    print("TCP state matches | established", sum(established[k] == 1 for k in expected_reads),
          "/", len(expected_reads), "| closed", sum(closed[k] == 1 for k in expected_closed),
          "/", len(expected_closed), "including two refusals")
    if (established != expected_reads or closed != expected_closed
            or len(tracked) != len(expected_closed)):
        print("Missing or incorrect TCP state observations")
        return 1
    if observed_bytes != expected or reads != expected_reads:
        print("Missing or incorrect byte measurements")
        return 1
    if delays:
        delays.sort()
        print("kernel to reader ms p95", delays[(95 * len(delays) - 1) // 100], "max", delays[-1])
    return 1 if missed or duplicates or extras else 2 if gaps else 0


def recovery():
    """Pause only this test's child observer. Keep the client and reader live."""
    import signal
    import time
    from unittest.mock import patch

    feed = linuxevents.feed
    matches, warnings, resumed, received = [], [], [], []
    worker = None
    with socket.socket(type=socket.SOCK_DGRAM) as receiver, socket.socket(type=socket.SOCK_DGRAM) as sender:
        receiver.settimeout(1)
        receiver.bind(("127.0.0.1", 0))
        sender.connect(receiver.getsockname())
        def send():
            sender.send(b"H")
            received.append(receiver.recvfrom(2) == (b"H", sender.getsockname()))

        def pause(proc):
            send()
            time.sleep(.1)
            proc.send_signal(signal.SIGSTOP)
            try:
                send()
                time.sleep(3.15)
            finally:
                proc.send_signal(signal.SIGCONT)
            time.sleep(.2)
            send()

        def observe(proc, seconds, stopping, local):
            nonlocal worker
            for item in feed(proc, seconds, stopping, local):
                if item["kind"] == "pulse" and worker is None:
                    worker = threading.Thread(target=pause, args=(proc,))
                    worker.start()
                yield item

        def receive(kind, app, detail, **row):
            if kind == "GAP" and "heartbeat_age_ms" in row:
                warnings.append(row["heartbeat_age_ms"])
            if kind == "RECOVER" and "interval" in row:
                resumed.append(row["interval"])
            if (kind == "TARGET" and app == "OpenCode" and row["protocol"] == "udp4"
                    and (row["ip"], row["port"]) == receiver.getsockname()
                    and row["local_port"] == sender.getsockname()[1]):
                matches.append((row["interval"], row["subject"]["process"]))

        try:
            with patch.object(linuxevents, "feed", observe):
                linuxevents.watch(Monitor(receive, include_local=True), 5)
        finally:
            if worker is not None:
                worker.join(6)
    print("UDP confirmed", sum(received), "matched", len(matches), "warning ms", warnings,
          "recovery intervals", resumed)
    if received != [True] * 3:
        return 2
    return int(not (len(warnings) == 1 and warnings[0] >= 3000 and resumed == [2]
                    and [i for i, _ in matches] == [1, 2, 2]
                    and matches[0][1] != matches[1][1] == matches[2][1]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=int, default=100)
    parser.add_argument("--rate", type=int, default=100)
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--identity", action="store_true",
                        help="verify sibling threads and same-image exec on one inherited UDP socket")
    checks.add_argument("--recovery", action="store_true",
                        help="pause the verifier's own helper and check heartbeat recovery instead of load")
    args = parser.parse_args()
    if sys.platform != "linux" or not os.getuid() or min(args.attempts, args.rate) <= 0:
        parser.error("run as an ordinary Linux user with positive counts")
    if not args.identity and Path(sys.executable).name == "opencode":
        try:
            return recovery() if args.recovery else exercise(args.attempts, args.rate)
        except engine.Unavailable as exc:
            print(exc)
            return 2
    with tempfile.TemporaryDirectory() as folder:
        client = Path(folder) / "opencode"
        shutil.copyfile(sys.executable, client)
        client.chmod(0o700)
        if args.identity:
            try:
                return identity(client)
            except engine.Unavailable as exc:
                print(exc)
                return 2
        return subprocess.run([client, "-B", __file__, *sys.argv[1:]]).returncode


if __name__ == "__main__":
    sys.exit(main())
