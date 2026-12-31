"""Passive macOS helper check. No prompts or app launches. Print counts only."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes
import ipaddress
import os
import subprocess
import time
import uuid

from eventsource import buffered, helper, stream
from harnesswatch import classify, remote
from macos import processes
from reports import APPS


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
        found[pid] = (owner.app, owner.start, *(lifetime or (None, None)))
    return found


def lsof(pids, *options):
    args = ["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(map(str, pids)), *options, "-Fpn"]
    result = subprocess.run(args, text=True, capture_output=True, timeout=8)
    if result.stderr or result.returncode not in (0, 1):
        raise RuntimeError("lsof unavailable or incomplete")
    return result.stdout.splitlines()


def sample(helper_pid):
    before = owners()
    lines = lsof(before, "-iTCP", "-sTCP:ESTABLISHED") if before else []
    after = owners()
    observer = lsof([os.getpid(), helper_pid], "-i")
    sockets = set()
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
                sockets.add((*before[pid], int(local.rsplit(":", 1)[1]), *peer))
    return sockets, unstable, sum(line.startswith("n") for line in observer)


def trial(number):
    native, reference = set(), set()
    pending = []
    losses = unstable = observer = 0
    with helper() as proc, buffered(stream(proc, 25)) as events, ThreadPoolExecutor(1) as pool:
        due = 0
        for row in events:
            if row["kind"] == "flow" and row["proto"] == "TCP" and row["port"]:
                owner = row["owner"]
                ip = ipaddress.ip_address(row["ip"])
                ip = getattr(ip, "ipv4_mapped", None) or ip
                if ip.is_global and not ip.is_multicast:
                    image = owner["image"] if uuid.UUID(owner["image"]).int else None
                    native.add((owner["app"], owner["birth"], owner["process"], image,
                                row["local"], str(ip), row["port"]))
            elif row["kind"] in ("lag", "gap", "unverified", "owner_changed"):
                losses += 1
            elif row["kind"] == "pulse":
                if row.get("hostFailures") or row.get("dropped") or row.get("watchFailures"):
                    losses += 1
                if len(pending) < 5 and time.monotonic() >= due:
                    pending.append(pool.submit(sample, proc.pid))
                    due = time.monotonic() + 1.8
                elif len(pending) == 5 and pending[-1].done():
                    break
        for task in pending:
            sockets, changed, own = task.result()
            reference.update(sockets)
            unstable += changed
            observer += own
    missing = reference - native
    by_app = Counter(item[0] for item in reference)
    print(f"trial {number} | {len(pending)} snapshots | matched {len(reference - missing)}/"
          f"{len(reference)} | unstable {unstable} | notices {losses} | observer TCP/UDP {observer}")
    no_image = False
    for app in APPS:
        count = by_app[app]
        unmatched = sum(item[0] == app for item in missing)
        outcome = f"{count - unmatched}/{count}" if count else "inconclusive"
        partial = sum(item[0] == app and item[3] is None for item in reference)
        no_image |= bool(partial)
        print(f"  {app} {outcome} | missing image {partial}")
    if missing or observer:
        return 1
    if len(pending) != 5 or losses or unstable or no_image or not all(by_app[a] for a in APPS):
        return 2
    return 0


if __name__ == "__main__":
    results = [trial(i + 1) for i in range(3)]
    raise SystemExit(1 if 1 in results else max(results))
