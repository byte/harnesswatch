"""Passive macOS helper check. No launches or prompts. Print counts, roles and numeric versions."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import ctypes
from dataclasses import dataclass
import ipaddress
import os
import subprocess
import time
from typing import Optional
import uuid

from eventsource import buffered, helper, stream
from harnesswatch import classify, remote
from macos import processes
from reports import APPS, bundle_function
from versions import numeric


def identity(pid):
    # PROC_PIDUNIQIDENTIFIERINFO. Keep the raw lifetime and image in memory.
    info = (ctypes.c_uint64 * 7)()
    size = ctypes.sizeof(info)
    if ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidinfo(
            pid, 17, ctypes.c_uint64(0), info, size) != size:
        return None
    if not info[2]:
        return None
    image = uuid.UUID(bytes=bytes(info)[:16])
    return info[2], str(image).upper() if image.int else None


def owners():
    found = {}
    for pid, owner in processes(classify).items():
        lifetime = identity(pid)
        role = {"CLI candidate": "cli", "shared ChatGPT host": "shared-host",
                "Codex helper": "bundle", "bundle component": "bundle",
                "language server candidate": "language server candidate"}[owner.component]
        if owner.function == "Language server":
            role = "Language server"
        found[pid] = (owner.app, owner.start, *(lifetime or (None, None)), role)
    return found


def lsof(pids, *options):
    args = ["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(map(str, pids)), *options, "-Fpn"]
    result = subprocess.run(args, text=True, capture_output=True, timeout=8)
    if result.stderr or result.returncode not in (0, 1):
        raise RuntimeError("lsof unavailable or incomplete")
    return result.stdout.splitlines()


@dataclass
class Sample:
    start: int
    finish: int
    sockets: dict
    unstable: int = 0
    observer: int = 0
    present: tuple = ()


def sample(helper_pid):
    before = owners()
    start = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    lines = lsof(before, "-iTCP", "-sTCP:ESTABLISHED") if before else []
    finish = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    after = owners()
    observer = lsof([os.getpid(), helper_pid], "-i")
    sockets = {}
    unstable = 0
    pid = None
    for line in lines:
        if line.startswith("p"):
            pid = int(line[1:])
        elif line.startswith("n") and "->" in line:
            if pid not in before or before[pid] != after.get(pid) or not before[pid][2]:
                unstable += 1
                continue
            local, target = line[1:].split("->", 1)
            peer = remote(target)
            if peer:
                key = (*before[pid][:-1], int(local.rsplit(":", 1)[1]), *peer)
                if key in sockets:
                    unstable += 1
                sockets[key] = before[pid][-1]
    present = tuple(app for app in APPS if any(owner[0] == app and owner[2] and owner == after.get(pid)
                                                for pid, owner in before.items()))
    return Sample(start, finish, sockets, unstable, sum(line.startswith("n") for line in observer), present)


@dataclass
class Observation:
    socket: tuple
    role: str
    version: str
    first: int
    end: Optional[int] = None


class Trace:
    """Compare each lsof read with callback lifetimes on the same monotonic clock."""
    def __init__(self):
        self.active = {}
        self.by_socket = defaultdict(list)
        self.through = 0

    def record(self, row):
        kind = row["kind"]
        if kind == "pulse":
            self.through = row["callbackNs"]
            return
        if kind not in ("flow", "end", "owner_changed"):
            return
        token = row["id"]
        candidate = None
        if kind == "flow" and row["proto"] == "TCP" and row["port"] and row["state"] != "Closed":
            owner = row["owner"]
            ip = ipaddress.ip_address(row["ip"])
            ip = getattr(ip, "ipv4_mapped", None) or ip
            if ip.is_global and not ip.is_multicast:
                image = owner["image"] if uuid.UUID(owner["image"]).int else None
                key = (owner["app"], owner["birth"], owner["process"], image,
                       row["local"], str(ip), row["port"])
                role = ("Language server" if bundle_function(owner) == "Language server"
                        else owner["component"])
                version = owner.get("version")
                candidate = Observation(key, role, version if numeric(version) else "unknown", row["callbackNs"])
        old = self.active.get(token)
        if old:
            if candidate and (old.socket, old.role) == (candidate.socket, candidate.role):
                return
            old.end = row["callbackNs"]
            del self.active[token]
        if candidate:
            self.active[token] = candidate
            self.by_socket[candidate.socket].append(candidate)

    def compare(self, key, role, start, finish):
        overlap = [e for e in self.by_socket.get(key, ())
                   if e.first <= finish and (e.end is None or e.end >= start)]
        if not overlap:
            return ("outside window" if key in self.by_socket else "missing"), None
        if len(overlap) != 1:
            return "ambiguous", None
        entry, = overlap
        if entry.role != role:
            return "role mismatch", None
        return "matched", entry.version


def assess(number, trace, samples, expected, losses):
    reference, failed = set(), set()
    outcomes, roles = Counter(), Counter()
    unstable = observer = 0
    present, attributable = set(), set()
    covered = 0
    for sample in samples:
        unstable += sample.unstable
        observer += sample.observer
        present.update(sample.present)
        if sample.finish > trace.through:
            continue
        covered += 1
        for key, role in sample.sockets.items():
            reference.add(key)
            result, version = trace.compare(key, role, sample.start, sample.finish)
            outcomes[result] += 1
            if result != "matched":
                failed.add(key)
            else:
                roles[key[0], role, version] += 1
                if role != "shared-host":
                    attributable.add(key[0])
    print(f"trial {number} | {len(samples)} snapshots | matched {len(reference - failed)}/"
          f"{len(reference)} distinct tuples in every sampled window | unstable {unstable} | "
          f"notices {losses} | observer TCP/UDP {observer}")
    print("  Socket checks including repeats", dict(outcomes), f"| reads covered by final pulse {covered}/{len(samples)}")
    by_app = Counter(item[0] for item in reference)
    no_image = False
    for app in APPS:
        count = by_app[app]
        unmatched = sum(item[0] == app for item in failed)
        quiet = "no stable process" if app not in present else "no comparable public TCP"
        outcome = f"{count - unmatched}/{count}" if count else "inconclusive, " + quiet
        if count and not unmatched and app not in attributable:
            outcome += " (shared host only)"
        partial = sum(item[0] == app and item[3] is None for item in reference)
        no_image |= bool(partial)
        print(f"  {app} {outcome} | missing image {partial}")
        for (family, role, version), checks in sorted(roles.items()):
            if app == family:
                print(f"    {role} | version {version} | matched checks {checks}")
    if observer or outcomes["role mismatch"] or outcomes["missing"] or outcomes["outside window"]:
        return 1
    if (failed or covered != expected or len(samples) != expected or losses or unstable or no_image
            or not attributable.issuperset(APPS)):
        return 2
    return 0


def trial(number, snapshots=5):
    trace = Trace()
    pending = []
    losses = 0
    with helper() as proc, buffered(stream(proc, 25)) as events, ThreadPoolExecutor(1) as pool:
        due = 0
        for row in events:
            trace.record(row)
            if row["kind"] in ("lag", "gap", "unverified", "owner_changed"):
                losses += 1
            elif row["kind"] == "pulse":
                if any(row.get(field) for field in ("hostFailures", "dropped", "watchFailures", "undescribed")):
                    losses += 1
                if len(pending) < snapshots and time.monotonic() >= due:
                    pending.append(pool.submit(sample, proc.pid))
                    due = time.monotonic() + 1.8
                elif (len(pending) == snapshots and pending[-1].done()
                      and trace.through >= pending[-1].result().finish):
                    break
        results = [task.result() for task in pending]
    return assess(number, trace, results, snapshots, losses)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="diagnostic only, one trial with two snapshots")
    args = parser.parse_args()
    results = [trial(1, 2)] if args.quick else [trial(i + 1) for i in range(3)]
    raise SystemExit(1 if 1 in results else max(results))
