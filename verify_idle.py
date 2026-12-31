"""Measure the minimized macOS dashboard and its own child processes. No traffic generator."""
import argparse
from collections import Counter
import ctypes as c
from dataclasses import dataclass
import math
import os
import platform
import subprocess
import sys
import time
from unittest.mock import patch

import dashboard
import diagnostics
import harnesswatch
from verify_display import notice_category


@dataclass(frozen=True)
class Sample:
    at: float
    desktop: float
    children: float
    rss: int
    count: int
    load: float

    @property
    def cpu(self):
        return self.desktop + self.children


class Meter:
    def __init__(self):
        self.lib = c.CDLL("/usr/lib/libproc.dylib")
        self.pid = os.getpid()
        base = (c.c_uint32 * 2)()
        if c.CDLL(None).mach_timebase_info(c.byref(base)) or not all(base):
            raise RuntimeError("unavailable Mach clock scale")
        self.scale = base[0] / base[1] * 1e-9
        # Verify CPU units against the process clock before measuring children.
        before = time.process_time()
        observed = self.usage(self.pid)[0]
        after = time.process_time()
        if not before - .002 <= observed <= after + .002:
            raise RuntimeError("unrecognized process CPU clock")

    def children(self):
        pids = (c.c_int * 32)()
        size = self.lib.proc_listchildpids(self.pid, pids, c.sizeof(pids))
        if not 0 <= size < len(pids) or any(pid <= 0 for pid in pids[:size]):
            raise RuntimeError("unable to enumerate monitor children")
        return sorted(pids[:size])

    def usage(self, pid):
        # Darwin sys/resource.h rusage_info_v2. Include already reaped children.
        info = (c.c_uint64 * 20)()
        if self.lib.proc_pid_rusage(pid, 2, c.byref(info)):
            raise OSError("monitor process unavailable")
        return (info[2] + info[3]) * self.scale, (info[12] + info[13]) * self.scale, info[8]

    def sample(self):
        for _ in range(3):
            pids = self.children()
            try:
                active = [self.usage(pid) for pid in pids]
                own, reaped, rss = self.usage(self.pid)
            except OSError:
                continue
            if pids and pids == self.children():
                return Sample(time.monotonic(), own, reaped + sum(a+b for a, b, _ in active),
                              rss + sum(r for _, _, r in active), len(pids), os.getloadavg()[0])
        raise RuntimeError("inconsistent child accounting")


def distribution(values):
    ordered = sorted(values)
    return "/".join(f"{ordered[math.ceil(len(ordered)*q)-1]:.3f}" for q in (.50, .95, .99))


def rate(first, last):
    elapsed = last.at - first.at
    if elapsed <= 0 or last.desktop < first.desktop or last.children < first.children:
        raise RuntimeError("inconsistent CPU clocks")
    return (last.cpu - first.cpu) * 100 / elapsed


def summary(samples):
    if len(samples) < 2 or any(s.count < 1 or s.rss <= 0 for s in samples):
        raise RuntimeError("incomplete process accounting")
    first, last = samples[0], samples[-1]
    elapsed = last.at - first.at
    combined = rate(first, last)
    main = (last.desktop - first.desktop) * 100 / elapsed
    peak = max(s.rss for s in samples) / 2**20
    rates = [rate(a, b) for a, b in zip(samples, samples[1:])]
    longest = max(b.at - a.at for a, b in zip(samples, samples[1:]))
    print(f"{elapsed:.3f}s minimized, {len(rates)} intervals, {min(s.count for s in samples)}"
          f"–{max(s.count for s in samples)} children, longest interval {longest:.3f}s, peak 1m load {max(s.load for s in samples):.2f}")
    print(f"CPU % of one core, desktop {main:.3f}, children {combined-main:.3f}, combined {combined:.3f}")
    split = next((s for s in samples if s.at - first.at >= 10), None)
    if split and last.at > split.at:
        print(f"First {split.at-first.at:.3f}s CPU {rate(first, split):.3f}%,"
              f" remainder {rate(split, last):.3f}% (children "
              f"{100*(last.children-split.children)/(last.at-split.at):.3f}%)")
    print("Interval CPU % p50/p95/p99", distribution(rates))
    print("Combined RSS MiB p50/p95/p99", distribution(s.rss / 2**20 for s in samples), f"peak sampled {peak:.3f}")
    return elapsed, combined, peak, longest


def assessment(samples, status, health, snapshot, evidence):
    elapsed, cpu, peak, longest = summary(samples)
    print("Retained flows", sum(p.flows for p in snapshot["peers"]), "gaps", health["gaps"],
          "unresolved", health["unresolved"], "omitted", health["omitted"], "exit", status)
    categories = Counter(notice_category(b" " + message.encode() + b" ")
                         for _, kind, message in snapshot["notices"] if kind == "Gap")
    if categories:
        print("Recent gaps", dict(categories))
    checks = snapshot["checks"]
    if evidence:
        print("Last checks", dict(Counter(c["state"] for c in checks.values())))
    full = elapsed >= 600 and evidence
    if not full:
        print("Diagnostic sample only. Full target requires 600s with normal evidence readers.")
    if (status or health["gaps"] or health["unresolved"] or health["omitted"] or longest > 2
            or (full and (set(checks) != set(diagnostics.BASE)
                          or any(c["state"] != "checked" for c in checks.values())))):
        print("Coverage or sampling incomplete.")
        return 2
    return int(full and (cpu >= 1 or peak >= 150))


def run(seconds, evidence):
    samples = []
    result = []
    meter = Meter()
    original = dashboard.Dashboard.__init__
    launched = time.monotonic()

    def setup(ui, root, *args):
        original(ui, root, *args)

        def check():
            state = ui.session.status()
            if not ui.worker.is_alive() or state["stale"]:
                raise RuntimeError("collector stopped or stale")
            if not samples and (not ui.session.ready or root.state() != "iconic"):
                if time.monotonic() - launched > 25:
                    raise RuntimeError("collector or minimized window unavailable")
                root.after(100, check)
                return
            if root.state() != "iconic":
                raise RuntimeError("window restored during measurement")
            samples.append(meter.sample())
            if len(samples) == 1:
                print("Minimized, live, counting diagnostic readers" if evidence else "Minimized, live, network only",
                      flush=True)
            if samples[-1].at - samples[0].at < seconds:
                root.after(1000, check)
                return
            result.append(ui.session)
            ui.close()

        root.after(150, root.iconify)
        root.after(300, check)

    args = ["hw", "--dashboard", "--backend", "events"]
    if not evidence:
        args.append("--network-only")
    with patch.object(sys, "argv", args), patch.object(dashboard.Dashboard, "__init__", setup):
        status = harnesswatch.main()
    if not result:
        raise RuntimeError("idle measurement incomplete")
    return assessment(samples, status, result[0].status(), result[0].snapshot(), evidence)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--with-evidence", action="store_true", help="include normal local diagnostics")
    options = parser.parse_args()
    if sys.platform != "darwin" or not 1 <= options.seconds <= 3600:
        parser.error("requires macOS and 1–3600 seconds")
    print(platform.mac_ver()[0], platform.machine(), subprocess.check_output(
        ["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip())
    raise SystemExit(run(options.seconds, options.with_evidence))
