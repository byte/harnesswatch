"""Foreground M2 socket snapshots. No application files or remote lookups."""
from collections import Counter, deque
from contextlib import contextmanager
from dataclasses import dataclass, field
import re
import threading
import time

import engine

NAMES = {"claude": "Claude", "codex": "Codex", "amp": "Amp",
         "agy": "Antigravity", "antigravity": "Antigravity", "opencode": "OpenCode",
         "cursor": "Cursor", "cursor-agent": "Cursor", "grok": "Grok"}


def installed_cli(image, platform):
    # A shared `agent` link says nothing about its target. Only use resolved
    # kernel paths, and only recognize Node in the Cursor release directory.
    if image.endswith("/node") and re.search(
            r"/\.local/share/cursor-agent/versions/[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{7}/node\Z", image):
        return "Cursor"
    folder, _, name = image.rpartition("/")
    if folder.endswith("/.grok/downloads") and re.fullmatch(
            r"(?:grok|agent-host-[0-9]+\.[0-9]+\.[0-9]+)-" + platform + r"-(?:x86_64|aarch64)", name):
        return "Grok"


@dataclass
class Snapshot:
    protocols: dict = field(default_factory=dict)
    rows: set = field(default_factory=set)
    unresolved: int = 0
    changed_fds: int = 0
    recovered_udp: int = 0
    denied: int = 0
    malformed: int = 0
    counters: dict = field(default_factory=dict)
    socket_ids: dict = field(default_factory=dict)
    counter_status: str = "unavailable"
    bindings: Counter = field(default_factory=Counter)
    binding_status: dict = field(default_factory=dict)

    def binding_counts(self):
        counts = Counter()
        for (app, _, proto), count in self.bindings.items():
            counts[app, proto] += count
        return [[app, proto, count] for (app, proto), count in sorted(counts.items())]

    def counter_coverage(self):
        return len(self.counters), sum(row[2].startswith("tcp") for row in self.rows)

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
        for proto, state in self.binding_status.items():
            result[proto + "-bindings"] = dict(status=state, reason="bound only, no traffic evidence")
        if self.denied and not self.rows and not self.bindings:
            result["owner"] = dict(status="permission denied", reason="process metadata checks denied")
        if result["collector"]["status"] != "sampled":
            result["close"] = result["collector"].copy()
        matched, total = self.counter_coverage()
        result["bytes"] = dict(status=self.counter_status,
                               reason=f"{counter_name(platform)} on {matched}/{total} TCP rows, UDP unavailable")
        return result


def counter_name(platform):
    return "Windows EStats" if platform == "win32" else "TCP_INFO"


def description(platform):
    return "Windows IP Helper" if platform == "win32" else "Linux procfs in current network namespace"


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
    counters = ("TCP data bytes where available, sends include retries" if platform == "linux"
                else "TCP bytes only with existing EStats, includes retries")
    return (description(platform) + scope + udp + " | experimental 1s sampling, short flows may be missed"
            f" | {counters} | current user only | no direction or payloads"
            " | proxies, VPNs, resolvers and guest boundaries can hide ownership"
            " | no WSL, VM, container or remote attribution")


# Keep polling independent of terminal output. The worker never touches the
# journal or terminal. Only three completed snapshots may wait for display.
STALE = 3.0
TIMEOUT = 10.0


def pause(stop, delay):
    stop.wait(max(0, delay))


@contextmanager
def snapshots(platform, include_local, seconds, now):
    stop = threading.Event()
    pending = deque(maxlen=3)
    changed = threading.Condition()
    finished = False
    failure = None

    def sample():
        nonlocal finished, failure
        start = time.monotonic()
        number = 0
        clock = engine.WatchClock()
        try:
            while not stop.is_set():
                tick = time.monotonic()
                if number and seconds and tick - start >= seconds:
                    break
                before = clock.sample()
                data = collect(platform, include_local)
                number += 1
                stamp = now()
                during = clock.sample()
                row = (number, tick, time.monotonic(), stamp, clock.wall, during or before,
                       bool(during), bool(clock.timers), data)
                with changed:
                    pending.append(row)
                    changed.notify()
                due = min(tick + 1, start + seconds) if seconds else tick + 1
                pause(stop, due - time.monotonic())
        except Exception as exc:
            failure = "permission denied" if isinstance(exc, PermissionError) else "collector failed"
        finally:
            with changed:
                finished = True
                changed.notify()

    def receive():
        with changed:
            if not pending and not finished:
                changed.wait(0.2)
            if pending:
                return pending.popleft()
            if finished:
                if failure:
                    raise engine.Unavailable(failure)
                return None
            return ()  # heartbeat tick while waiting for the OS

    worker = threading.Thread(target=sample, daemon=True, name="socket-sampler")
    worker.start()
    try:
        yield receive, stop
    finally:
        stop.set()
        worker.join(timeout=0.25)


def probe(platform, include_local=False):
    print(boundary(platform, include_local))
    started = time.monotonic()
    try:
        with snapshots(platform, include_local, 1, lambda: None) as (read, _):
            while time.monotonic() - started < TIMEOUT:
                row = read()
                if row is None:
                    raise engine.Unavailable("no samples")
                if row:
                    sample = row[-1]
                    break
            else:
                raise engine.Unavailable("probe timed out")
    except engine.Unavailable as exc:
        print("Sample unavailable", exc)
        return 1
    for name, cell in sample.coverage(platform).items():
        print(f"{name:<19} {cell['status']:<14} {cell['reason']}")
    print("Matched socket rows", len(sample.rows), "| denied checks", sample.denied,
          "| unresolved", sample.unresolved, "| descriptor races", sample.changed_fds,
          "| malformed", sample.malformed)
    return int("sampled" not in sample.protocols.values())


def watch(monitor, platform, seconds, now):
    flows = engine.SampledFlows(monitor, time_basis="sample completion")
    start = time.monotonic()
    previous = wall = last_status = None
    current = None
    prior_problems = set()
    prior_bindings = []
    binding_interval = sleep_clock = None
    measured_tcp = total_tcp = recovered_udp = 0
    sequence = 0
    stale = delayed = False
    cadence = stamp = None

    def health():
        age = None if previous is None else round((time.monotonic() - previous) * 1000)
        return dict(last_sample=stamp, sample_age_ms=age, sample_interval_ms=cadence,
                    sample=flows.sample, interval=flows.interval, sleep_clock=sleep_clock, losses=dict(monitor.losses))

    def status(label, final=False, unavailable=False):
        coverage = (current or Snapshot()).coverage(platform)
        if unavailable:
            coverage["collector"] = dict(status="unavailable", reason="sampling interrupted")
        fields = dict(coverage=coverage, **health())
        fields.update(tcp_readings=measured_tcp, tcp_observations=total_tcp)
        if platform == "linux":
            fields["recovered_udp_rows"] = recovered_udp
        if final:
            label += f" | {counter_name(platform)} readings {measured_tcp}/{total_tcp}"
            if recovered_udp:
                label += f" | UDP rows recovered on reread {recovered_udp}"
            fields["active"] = len(flows.active)
        monitor.portable_status(label, **fields)

    with monitor.interrupts(lambda: previous is not None) as stopping, \
            snapshots(platform, monitor.include_local, seconds, now) as (read, stop):
        while True:
            if stopping():
                stop.set()
            try:
                row = read()
                if row is None:
                    break
                if not row:
                    elapsed = time.monotonic() - (start if previous is None else previous)
                    if elapsed >= STALE and not stale:
                        stale = True
                        monitor.send("GAP", "Monitor", "No new socket sample for three seconds",
                                     interrupted=len(flows.active), missing_flows=None, **health())
                        flows.reset()
                        status("Socket sampling stalled", unavailable=True)
                    if elapsed >= TIMEOUT:
                        raise engine.Unavailable("sample timed out")
                    continue
            except engine.Unavailable as exc:
                status("Sampling stopped", True, True)
                monitor.send("GAP", "Monitor", f"Socket sampling stopped ({exc})", **health())
                raise
            monitor.portable_tick()
            number, tick, completed, when, clock, gap, crossed, sleep_clock, sample = row
            dropped = number - sequence - 1
            sequence = number
            cadence = None if previous is None else round((completed - previous) * 1000)
            lag = time.monotonic() - completed
            if lag >= 0.5 and not delayed:
                delayed = True
                monitor.send("GAP", "Monitor", "Sample display delayed",
                             queue_delay_ms=round(lag * 1000))
            elif lag < 0.1 and delayed:
                delayed = False
                monitor.send("RECOVER", "Monitor", "Sample display caught up")
            if dropped:
                monitor.loss("dropped sample", dropped)
            if gap or (not stale and (dropped or completed - tick > 2 or
                    (previous is not None and (cadence > 2000 or abs(clock - wall - cadence / 1000) > 2)))):
                fields = dict(gap or {})
                reason = fields.pop("reason", "Sampling interrupted")
                fields.setdefault("missing_flows", None)
                monitor.send("GAP", "Monitor", f"{reason} | sample discarded" if crossed
                             else f"{reason} | starting a new coverage interval",
                             interrupted=len(flows.active), sample_interval_ms=cadence, last_sample=stamp,
                             interval=flows.interval + 1, dropped_samples=dropped, **fields)
                flows.reset()
                stale = True
                if crossed:
                    status("Clock changed during socket sweep", unavailable=True)
                    continue
            stamp = when
            changed = (stale or current is None or current.protocols != sample.protocols
                       or current.counter_status != sample.counter_status
                       or current.binding_status != sample.binding_status)
            measured, total = sample.counter_coverage()
            measured_tcp += measured
            total_tcp += total
            recovered_udp += sample.recovered_udp
            previous, wall, current = completed, clock, sample
            if "sampled" not in sample.protocols.values():
                status("No readable socket table", True)
                monitor.send("GAP", "Monitor", "All socket tables unavailable")
                raise engine.Unavailable
            monitor.pulse()
            flows.begin()
            if stale:
                stale = False
                monitor.send("RECOVER", "Monitor", "Socket sampling resumed", **health())
            if monitor.include_local:
                counts = sample.binding_counts()
                if counts != prior_bindings or (counts and binding_interval != flows.interval):
                    detail = ", ".join(f"{app} {proto} {n}" for app, proto, n in counts)
                    if any(state != "sampled" for state in sample.binding_status.values()):
                        detail = (detail + " | " if detail else "") + "coverage incomplete"
                    monitor.send("STATUS", "Monitor",
                                 "UDP bindings with no visible peer | " + (detail or "none observed")
                                 + " | sends unknown", udp_bindings=counts)
                    prior_bindings = counts
                    binding_interval = flows.interval
            if changed or completed - last_status >= 30:
                available = ", ".join(p for p, s in sample.protocols.items() if s == "sampled")
                timing = f" | interval {cadence} ms" if cadence is not None else ""
                timing += f" | {counter_name(platform)} {sample.counter_status} {measured}/{total}"
                status(f"LIVE sampled | {available} | {boundary(platform, monitor.include_local)}"
                       f"{timing} | age {round(lag * 1000)} ms")
                last_status = completed
            tables = dict(sample.protocols)
            tables.update({p + " bindings": state for p, state in sample.binding_status.items()
                           if p not in sample.protocols})
            problems = {p for p, state in tables.items() if state != "sampled"}
            for p in sorted(problems - prior_problems):
                monitor.send("GAP", "Monitor", f"{p} {tables[p]}")
            for p in sorted(prior_problems - problems):
                monitor.send("RECOVER", "Monitor", f"{p} readable again")
            prior_problems = problems
            for reason, count in (("unresolved", sample.unresolved), ("access denied", sample.denied),
                                  ("closed or reused descriptor", sample.changed_fds),
                                  ("malformed", sample.malformed), ("missing table", len(problems))):
                if count:
                    monitor.loss(reason, count)
            for row in sorted(sample.rows):
                app, identity, proto, local, peer, component = row
                cookie, rx, tx = sample.counters.get(row, (None, None, None))
                endpoint = local[0] if platform == "linux" else local
                layer = "windows-estats" if platform == "win32" else "linux-tcp-info"
                flows.observe(stamp, app, identity, proto, local, peer, rx, tx, component,
                              socket_id=sample.socket_ids.get(row, cookie),
                              counter_layer=layer if cookie is not None else None,
                              local_port=endpoint[1] if monitor.include_local else None)
            flows.complete()
    if not flows.sample:
        raise engine.Unavailable("No complete socket sweep")
    status(f"{flows.sample} samples | {monitor.observations} matched observations", True, unavailable=stale)
