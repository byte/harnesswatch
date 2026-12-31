"""Opt-in Linux loopback test. A private copy of Python plays a named client."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading

import engine
from harnesswatch import Monitor
import linuxevents
from verify_sampling import Trial


def exercise(attempts, rate):
    trial = Trial(attempts, rate)
    delays = []
    gaps = 0

    def receive(kind, app, detail, **fields):
        nonlocal gaps
        if kind == "STATUS" and detail.startswith("LIVE events"):
            trial.ready.set()
        if kind == "GAP":
            gaps += 1
        if kind == "TARGET" and app == "OpenCode":
            proto = fields["protocol"]
            if (proto, fields["ip"], fields["port"]) in trial.targets:
                trial.observed[proto, fields["local_port"]] += 1
                delays.append(fields["kernel_delay_ms"])

    with ExitStack() as stack:
        trial.listen(stack)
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
    if delays:
        delays.sort()
        print("kernel to reader ms p95", delays[(95 * len(delays) - 1) // 100], "max", delays[-1])
    return 1 if missed or duplicates or extras else 2 if gaps else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=int, default=100)
    parser.add_argument("--rate", type=int, default=100)
    args = parser.parse_args()
    if sys.platform != "linux" or not os.getuid() or min(args.attempts, args.rate) <= 0:
        parser.error("run as an ordinary Linux user with positive counts")
    if Path(sys.executable).name == "opencode":
        try:
            return exercise(args.attempts, args.rate)
        except engine.Unavailable as exc:
            print(exc)
            return 2
    with tempfile.TemporaryDirectory() as folder:
        client = Path(folder) / "opencode"
        shutil.copyfile(sys.executable, client)
        client.chmod(0o700)
        return subprocess.run([client, "-B", __file__, *sys.argv[1:]]).returncode


if __name__ == "__main__":
    sys.exit(main())
