"""Foreground M2 socket snapshots. No application files or remote lookups."""
from dataclasses import dataclass, field
import time

import engine

NAMES = {"claude": "Claude", "codex": "Codex", "amp": "Amp",
         "agy": "Antigravity", "antigravity": "Antigravity", "opencode": "OpenCode"}


@dataclass
class Snapshot:
    protocols: dict = field(default_factory=dict)
    rows: set = field(default_factory=set)
    unresolved: int = 0
    denied: int = 0
    malformed: int = 0

    def coverage(self, platform):
        result = engine.capabilities("sampled", diagnostics=False)
        for name in ("collector", "owner", "open", "tcp4", "tcp6", "udp4", "udp6"):
            if name in self.protocols:
                status = self.protocols[name]
            elif name.startswith(("tcp", "udp")):
                status = "unavailable"
            elif not self.protocols:
                status = "untested"
            elif "sampled" in self.protocols.values():
                status = "sampled"
            else:
                status = "permission denied" if "permission denied" in self.protocols.values() else "unavailable"
            reason = "socket table snapshots can miss short connections"
            if name == "owner":
                reason = "same-user image and lifetime, family inferred, partial access possible"
            if name.startswith("udp"):
                reason = ("owner table has no remote endpoint" if platform == "win32"
                          else "only observed socket peers, no per-datagram evidence")
            if name == "collector":
                reason = description(platform)
            result[name] = dict(status=status, reason=reason)
        if self.denied and not self.rows:
            result["owner"] = dict(status="permission denied", reason="process metadata checks denied")
        if result["collector"]["status"] != "sampled":
            result["close"] = result["collector"].copy()
        result["bytes"] = dict(status="unavailable", reason="no transfer counters in these tables")
        return result


def description(platform):
    return "Windows IP Helper TCP" if platform == "win32" else "Linux procfs in current network namespace"


def collect(platform, include_local=False):
    if platform == "linux":
        from linuxwatch import snapshot
    elif platform == "win32":
        from windowswatch import snapshot
    else:
        raise engine.Unavailable("Unsupported platform")
    return snapshot(include_local=include_local)


def boundary(platform, include_local=False):
    scope = " | public and local peers" if include_local else " | public peers"
    udp = " | UDP destinations unavailable" if platform == "win32" else " | no per-datagram peers"
    return (description(platform) + scope + udp + " | experimental 1s sampling, short flows may be missed"
            " | current user only | no bytes, direction, payloads or app diagnostics"
            " | proxies, VPNs, resolvers and guest boundaries can hide ownership"
            " | no WSL, VM, container or remote attribution")


def probe(platform, include_local=False):
    print(boundary(platform, include_local))
    try:
        sample = collect(platform, include_local)
    except (OSError, ValueError, engine.Unavailable) as exc:
        print("Sample unavailable", type(exc).__name__)
        return 1
    for name, cell in sample.coverage(platform).items():
        print(f"{name:<19} {cell['status']:<14} {cell['reason']}")
    print("Matched socket rows", len(sample.rows), "| denied checks", sample.denied,
          "| unresolved", sample.unresolved, "| malformed", sample.malformed)
    return int("sampled" not in sample.protocols.values())


def watch(monitor, platform, seconds, now):
    flows = engine.SampledFlows(monitor, time_basis="sample completion")
    start = time.monotonic()
    previous = wall = last_status = None
    current = None
    cadence = None
    prior_problems = set()

    def status(label, final=False):
        fields = dict(coverage=current.coverage(platform), interval=flows.interval,
                      sample=flows.sample, sample_interval_ms=cadence, losses=dict(monitor.losses))
        if final:
            fields["active"] = len(flows.active)
        monitor.send("STATUS", "Monitor", label, **fields)

    with engine.interrupts(lambda: previous is not None) as stopping:
        while not stopping():
            tick = time.monotonic()
            if previous is not None and seconds and tick - start >= seconds:
                break
            try:
                sample = collect(platform, monitor.include_local)
            except (OSError, ValueError, engine.Unavailable) as exc:
                monitor.send("GAP", "Monitor", f"Socket sampling stopped ({type(exc).__name__})")
                raise engine.Unavailable from None
            completed, stamp, clock = time.monotonic(), now(), time.time()
            cadence = None if previous is None else round((completed - previous) * 1000)
            if ((previous is not None and (cadence > 2000 or abs(clock - wall - cadence / 1000) > 2))
                    or completed - tick > 2):
                monitor.send("GAP", "Monitor", "Late sample or clock change, continuity unknown",
                             interrupted=len(flows.active), sample_interval_ms=cadence)
                flows.reset()
            changed = current is None or current.protocols != sample.protocols
            previous, wall, current = completed, clock, sample
            if "sampled" not in sample.protocols.values():
                status("No readable socket table", True)
                monitor.send("GAP", "Monitor", "All socket tables unavailable")
                raise engine.Unavailable
            if changed or completed - last_status >= 30:
                available = ", ".join(p for p, s in sample.protocols.items() if s == "sampled")
                status(f"LIVE sampled | {available} | {boundary(platform, monitor.include_local)}")
                last_status = completed
            problems = {p for p, s in sample.protocols.items() if s != "sampled"}
            for p in sorted(problems - prior_problems):
                monitor.send("GAP", "Monitor", f"{p} {sample.protocols[p]}")
            for p in sorted(prior_problems - problems):
                monitor.send("RECOVER", "Monitor", f"{p} readable again")
            prior_problems = problems
            flows.begin()
            for reason, count in (("unresolved", sample.unresolved), ("access denied", sample.denied),
                                  ("malformed", sample.malformed), ("missing table", len(problems))):
                if count:
                    monitor.loss(reason, count)
            for app, identity, proto, local, peer, component in sorted(sample.rows):
                endpoint = local[0] if platform == "linux" else local
                flows.observe(stamp, app, identity, proto, local, peer, None, None, component,
                              local_port=endpoint[1] if monitor.include_local else None)
            flows.complete()
            remaining = min(tick + 1, start + seconds) if seconds else tick + 1
            if not stopping():
                time.sleep(max(0, remaining - time.monotonic()))
    status(f"{flows.sample} samples | {monitor.observations} matched observations", True)
