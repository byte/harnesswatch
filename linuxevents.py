"""Explicit Linux event mode. Consume only the fixed metadata-only helper."""
from contextlib import contextmanager
import datetime as dt
import ipaddress
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import time

import engine
import reports
from flows import scoped_peer


HELPER = Path("/usr/libexec/harnesswatch-events")
APPS = {1: "Claude", 2: "Codex", 3: "Amp", 4: "Antigravity", 5: "OpenCode", 6: "Cursor", 7: "Grok"}
METHOD = "Linux kernel executable name"
# R5 always distinguishes exec generations and carries cgroup context.
# S and T advertise independently attached TCP state and I/O hooks.
SCOPED = (b"R5", b"R5T", b"R5S", b"R5ST")
LIFECYCLE = (b"R4", b"R4T", b"R5S", b"R5ST")
TCP_IO = (b"R2T", b"R3T", b"R4T", b"R5T", b"R5ST")
VERSIONED = (b"R3", b"R3T", b"R4", b"R4T", *SCOPED)
TRACK_LIMIT = 16384


def coverage(observed=(), ready=False, version=b"R"):
    caps = engine.capabilities("events", observed, ready, diagnostics=False)
    def cell(status, reason):
        return dict(status=status, reason=reason)

    caps["collector"] = cell("verified" if ready else "untested", "Linux TCP and UDP tracing hooks")
    for key, reason in (("owner", "current user and net namespace, executable basename only"),
                        ("direction", "attempt or I/O direction, delivery and initiator may be unknown")):
        caps[key] = cell("verified" if observed else "untested", reason)
    for proto in ("tcp4", "tcp6", "udp4", "udp6"):
        caps[proto] = cell("verified" if proto in observed else "untested", "target observed at kernel hook")
    for key in ("open", "close", "bytes"):
        caps[key] = cell("unavailable", "no socket inventory or lifecycle")
    if version in LIFECYCLE:
        for key, state in (("open", "ESTABLISHED"), ("close", "CLOSE")):
            caps[key] = cell("verified" if key in observed else "untested",
                             f"TCP {state} for observed outbound attempts only")
    if version in VERSIONED:
        caps["owner"]["reason"] = "current user and net namespace, basename or installed CLI layout"
    if version in SCOPED:
        caps["owner"]["reason"] += ", exec generation and task cgroup when available"
    if version != b"R":
        caps["bytes"] = cell("verified" if "measured" in observed else "untested",
                             ("TCP write/read returns and UDP attempted lengths" if version in TCP_IO
                              else "UDP attempted lengths only, TCP byte hooks unavailable"))
    for name, available, reason in (
        ("tcp-bytes", version in TCP_IO, "positive TCP read and write returns"),
        ("udp-bytes", version != b"R", "outbound attempted UDP data lengths"),
    ):
        state = ("verified" if name in observed else "untested") if available else "unavailable"
        caps[name] = cell(state, reason if available else "byte source not attached")
    caps["udp-sendto"] = cell("unavailable", "UDP targets observed, no per-datagram or API guarantee")
    return caps


def trusted(path):
    for entry in (*reversed(path.parents), path):
        info = entry.lstat()
        check = stat.S_ISREG if entry == path else stat.S_ISDIR
        if info.st_uid or info.st_mode & 0o022 or not check(info.st_mode):
            return False
    return bool(info.st_mode & 0o111) and not (info.st_mode & 0o6000)


@contextmanager
def helper():
    try:
        if not os.getuid() or os.getuid() != os.geteuid() or not trusted(HELPER):
            raise engine.Unavailable("Use an ordinary account and a trusted Linux event helper")
        proc = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env={}, cwd="/", start_new_session=True)
    except OSError:
        raise engine.Unavailable("Linux event helper unavailable | see README or use --backend sampled") from None
    try:
        yield proc
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()


def timing(stamp, clock, boundary):
    delay = (clock.stamp if clock else time.monotonic_ns()) - stamp
    if stamp <= 0 or delay < 0:
        raise ValueError
    when = (dt.datetime.fromtimestamp(clock.wall, dt.timezone.utc) if clock
            else dt.datetime.now(dt.timezone.utc))
    result = {"kernel_delay_ms": delay // 1_000_000}
    if stamp < boundary:
        # CLOCK_MONOTONIC excludes sleep. Backdating across an offset
        # change would assign a queued event a false wall timestamp.
        result["time_basis"] = "Linux reader receipt after clock interruption"
    else:
        when -= dt.timedelta(microseconds=delay // 1000)
    return dict(at=when.isoformat(), **result)


def transition(parts, clock, boundary):
    start, thread, stamp = map(int, parts[1:])
    if not (0 < start <= stamp and 0 < thread < 2**32):
        raise ValueError
    return dict(kind="transition", join=(start, thread), established=parts[0] == "A",
                **timing(stamp, clock, boundary))


def target(parts, include_local, version_tag=b"R", clock=None, boundary=0):
    op = parts[0]
    generation = group = None
    if version_tag in SCOPED:
        scope = re.fullmatch(r"!([0-9]{1,20}):([0-9]{1,20})", parts[-1])
        if not scope:
            raise ValueError
        generation, group = map(int, scope.groups())
        if max(generation, group) >= 2**64:
            raise ValueError
        parts = parts[:-1]
    thread = None
    if version_tag in LIFECYCLE and op == "E" and parts[-1].startswith("@"):
        thread = int(parts[-1][1:])
        if not 0 < thread < 2**32:
            raise ValueError
        parts = parts[:-1]
    release = None
    if version_tag in VERSIONED and len(parts) == 13:
        release = parts[-1]
        if (parts[1] != "1" or len(release) > 14
                or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", release)):
            raise ValueError
        parts = parts[:-1]
    amount = -1
    if version_tag != b"R":
        amount = int(parts[-1])
        parts = parts[:-1]
    elif op != "E":
        raise ValueError
    app, pid, start, inode, stamp, version, proto, local, port = map(int, parts[1:-1])
    ip = ipaddress.ip_address(parts[-1])
    if (ip.version != version or not 0 < local <= 65535 or not 0 < port <= 65535
            or min(pid, start, inode, stamp) <= 0):
        raise ValueError
    name = APPS[app]
    transport = {6: "tcp", 17: "udp"}[proto]
    extra = {"release": release} if release else {}
    if op in ("W", "D"):
        if version_tag not in TCP_IO or proto != 6 or not 0 < amount < 2**31:
            raise ValueError
        extra.update(operation="write" if op == "W" else "read", tcp_bytes=amount)
    elif op == "U":
        if proto != 17 or not -1 <= amount < 2**31:
            raise ValueError
        if amount >= 0:
            extra.update(udp_attempted_bytes=amount)
    elif op != "E" or amount != -1 or (version_tag != b"R" and proto != 6):
        raise ValueError
    peer = scoped_peer(str(ip), port, include_local)
    if peer:
        if thread is not None:
            extra["join"] = (stamp, thread)
        lifetime = pid, start, inode
        if generation is not None:
            lifetime += (generation,)
            extra["task_group"] = group
        return dict(kind="target", app=name, lifetime=lifetime,
                    **timing(stamp, clock, boundary),
                    protocol=transport + str(ipaddress.ip_address(peer[0]).version),
                    ip=peer[0], port=port, local_port=local if include_local else None, **extra)


def feed(proc, seconds, stopping, include_local):
    ready = ended = final_counts = False
    stop_at = None
    pending = b""
    losses = [0, 0]
    clock = engine.WatchClock()
    boundary = 0
    warned = False
    deadline = time.monotonic() + 5
    try:
        while True:
            now = time.monotonic()
            if ready and not proc.stdin.closed and not warned and now >= deadline - 1:
                warned = True
                yield dict(kind="interval", reason="Linux event heartbeat delayed",
                           heartbeat_age_ms=round((now - deadline + 4) * 1000))
            if now >= deadline:
                raise engine.Unavailable("Linux event heartbeat or shutdown timed out")
            if ready and not proc.stdin.closed and (stopping() or (stop_at and now >= stop_at)):
                proc.stdin.close()
                deadline = now + 3
            if not select.select([proc.stdout], [], [], 0.1)[0]:
                continue
            block = os.read(proc.stdout.fileno(), 16384)
            if not block:
                if not ready:
                    raise engine.Unavailable("Linux tracing unavailable | check helper permissions, BTF and hooks")
                if not ended or pending or proc.wait(timeout=1):
                    raise engine.Unavailable("Linux event stream interrupted")
                return
            gap = clock.sample()
            if gap:
                boundary = clock.stamp
                yield dict(kind="interval", **gap)
            *lines, pending = (pending + block).split(b"\n")
            if len(pending) > 256:
                raise ValueError
            for raw in lines:
                if ended or not raw or len(raw) > 256:
                    raise ValueError
                parts = raw.decode("ascii").split()
                if not ready:
                    if raw not in (b"R", b"R2", b"R2T", *VERSIONED):
                        raise ValueError
                    ready = True
                    version = raw
                    now = time.monotonic()
                    stop_at = now + seconds if seconds else None
                    deadline = now + 4
                    yield dict(kind="ready", version=version, heartbeat=clock.wall, sleep_clock=bool(clock.timers))
                elif parts[0] == "P" and len(parts) == 3:
                    if not proc.stdin.closed:
                        deadline = time.monotonic() + 4
                    warned = False
                    for i, reason in enumerate(("Linux ring overflow", "Linux target incomplete")):
                        total = int(parts[i + 1])
                        if total < losses[i]:
                            raise ValueError
                        if total > losses[i]:
                            yield dict(kind="gap", reason=reason, count=total - losses[i])
                            losses[i] = total
                    yield dict(kind="pulse", heartbeat=clock.wall, sleep_clock=bool(clock.timers))
                elif parts[0] in ("A", "C") and version in LIFECYCLE and len(parts) == 4:
                    yield transition(parts, clock, boundary)
                elif parts[0] in ("E", "W", "D", "U"):
                    item = target(parts, include_local, version, clock, boundary)
                    if item:
                        yield item
                elif raw == b"END" and proc.stdin.closed:
                    if not final_counts:
                        raise engine.Unavailable("Linux final loss counters missing, coverage incomplete")
                    ended = True
                else:
                    raise ValueError
                # Every helper sends a loss snapshot after draining the ring.
                final_counts = proc.stdin.closed and parts[0] == "P"
    except (KeyError, ValueError, OverflowError, IndexError, OSError, subprocess.TimeoutExpired):
        raise engine.Unavailable("Invalid or interrupted Linux event stream") from None


def probe():
    try:
        with helper() as proc:
            for item in feed(proc, 0, lambda: True, False):
                if item["kind"] == "ready":
                    version = item["version"]
        for name, cell in coverage(ready=True, version=version).items():
            print(f"{name:<19} {cell['status']:<14} {cell['reason']}")
        print("Attached and detached only. No traffic generated. Delivery untested.")
        return 0
    except engine.Unavailable as exc:
        print(exc, "| no settings changed")
        return 1


def watch(monitor, seconds):
    ready = delayed = False
    version = b"R"
    observed = set()
    intervals = engine.EventIntervals(monitor)
    tracking = {}
    sleep_clock = None
    last = time.monotonic()

    def attempts():
        return sum(t.attempts for t in monitor.linux.values())

    def status(message, final=False, failed=False):
        caps = coverage(observed, ready, version)
        if failed:
            caps["collector"] = dict(status="unavailable", reason="Linux observation stopped unexpectedly")
        monitor.portable_status(message, coverage=caps,
                     interval=intervals.number, last_heartbeat=intervals.last, sleep_clock=sleep_clock,
                     losses=dict(monitor.losses), targets=attempts(), **({"active": None} if final or failed else {}))

    try:
        with helper() as proc, monitor.interrupts(lambda: ready) as stopping, engine.buffered(
                feed(proc, seconds, stopping, monitor.include_local), timeout=6) as stream:
            for item in stream:
                kind = item.pop("kind")
                if kind in ("pulse", "ready"):
                    intervals.heartbeat(item)
                    monitor.pulse()
                    monitor.portable_tick()
                    sleep_clock = item.get("sleep_clock")
                if kind == "ready":
                    ready = True
                    version = item.get("version", b"R")
                    meter = ("legacy helper, bytes unavailable" if version == b"R" else
                             "TCP reads and writes, UDP attempted sizes" if version in TCP_IO else
                             "UDP attempted sizes, TCP byte hooks unavailable")
                    identity = "executable name or installed CLI layout" if version in VERSIONED else "executable name only"
                    if version in SCOPED:
                        identity += ", exec and cgroup tracking"
                    states = "TCP state tracking" if version in LIFECYCLE else "no TCP state tracking"
                    status(f"LIVE events | Linux | {meter} | {identity} | {states}"
                           " | current user and network namespace | no payloads or delivery proof")
                elif kind == "pulse":
                    if time.monotonic() - last >= 30:
                        last = time.monotonic()
                        status(f"Linux tracing active | {attempts()} attempts")
                elif kind == "interval":
                    tracking.clear()
                    intervals.reset(**item)
                    delayed = False
                elif kind == "gap":
                    reason, count = item["reason"], item["count"]
                    monitor.losses[reason] += count
                    tracking.clear()
                    intervals.reset(f"{reason} | {count:,} rows", lost_rows=count)
                elif kind in ("lag", "caught_up"):
                    slow = kind == "lag"
                    monitor.send("GAP" if slow else "RECOVER", "Monitor",
                                 "Output delayed" if slow else "Output caught up",
                                 queue_delay_ms=round(1000 * item["seconds"]))
                elif kind == "transition":
                    # State callbacks can execute long after the original
                    # process exits. Only the socket-local key can join them.
                    join = item.pop("join")
                    prior = tracking.get(join)
                    if not prior:
                        continue  # Filtered, lost or from an earlier interval.
                    app, details, connected = prior
                    established = item.pop("established")
                    if established:
                        if connected:
                            raise engine.Unavailable("Repeated TCP establishment")
                        tracking[join] = app, details, True
                    else:
                        del tracking[join]
                    observed.add("open" if established else "close")
                    monitor.linux[app].transition(established, connected)
                    state = "established" if established else "closed"
                    peer = f"{details['protocol']} {details['ip']} port {details['port']}"
                    monitor.send("CONNECTED" if established else "CLOSED", app,
                                 f"{peer} | TCP {state} | attempt {details['flow']}",
                                 tcp_state=state, interval=intervals.number,
                                 time_basis=item.pop("time_basis", "Linux monotonic estimate"),
                                 **details, **item)
                elif kind == "target":
                    if (item["kernel_delay_ms"] > 500) != delayed:
                        delayed = not delayed
                        monitor.send("GAP" if delayed else "RECOVER", "Monitor",
                                     "Linux delivery over 500 ms" if delayed else "Linux delivery caught up",
                                     kernel_delay_ms=item["kernel_delay_ms"])
                    app = item.pop("app")
                    lifetime = item.pop("lifetime")
                    task_group = item.pop("task_group", None)
                    if not monitor.include_local:
                        item.pop("local_port")
                    proto, ip, port = item["protocol"], item["ip"], item["port"]
                    observed.add(proto)
                    peer = app, ip, port
                    change = ""
                    if monitor.baseline is not None:
                        change = "KNOWN " if peer in monitor.baseline else "NEW "
                    monitor.seen.add(peer)
                    monitor.observations += 1
                    if app not in monitor.linux:
                        monitor.linux[app] = reports.LinuxTotals()
                    join = item.pop("join", None)
                    if join:
                        if join in tracking:
                            raise engine.Unavailable("Ambiguous Linux TCP state identity")
                        if len(tracking) >= TRACK_LIMIT:
                            monitor.losses["Linux state tracking reset"] += 1
                            tracking.clear()
                            intervals.reset("Linux TCP tracking limit reached")
                        item["flow"] = monitor.observations
                        details = dict(flow=item["flow"], ip=ip, port=port, protocol=proto)
                        tracking[join] = app, details, False
                    if monitor.linux[app].record(proto, item):
                        observed.update(("measured", proto[:3] + "-bytes"))
                    token = intervals.process(lifetime, monitor.observations)
                    owner = dict(component="Linux event candidate", confidence="name-only", method=METHOD,
                                 process=token, lifetime="process start and executable inode",
                                 user_scope="current user", role="candidate")
                    if task_group is not None:
                        owner["lifetime"] = "process start, executable inode and exec generation"
                        owner["network_namespace"] = "current"
                        owner["cgroup_token"] = (intervals.cgroup(task_group, monitor.observations)
                                                  if task_group else None)
                    release = item.pop("release", None)
                    basis = "name only"
                    if release:
                        owner.update(component="Claude version path candidate", confidence="inferred",
                                     method="Linux version path", version=release)
                        basis = f"version path {release}"
                    basis_time = item.pop("time_basis", "Linux monotonic estimate")
                    if basis_time != "Linux monotonic estimate":
                        basis += " | receipt time only"
                    common = dict(subject=owner, outcome="unknown", interval=intervals.number, time_basis=basis_time)
                    if "operation" in item:
                        write = item["operation"] == "write"
                        verb = "written to" if write else "read from"
                        monitor.send("TCP_IO", app, f"{change}{proto} {item['tcp_bytes']:,} B {verb}"
                                     f" {ip} port {port} | {basis} | socket I/O",
                                     direction="outbound" if write else "inbound", **common, **item)
                    else:
                        action = "connect" if proto.startswith("tcp") else "send"
                        if "udp_attempted_bytes" in item:
                            action += f" {item['udp_attempted_bytes']:,} B"
                        reference = f" {item['flow']}" if join else ""
                        monitor.send("TARGET", app, f"{change}{proto} {action} attempt{reference} to {ip} port {port}"
                                     f" | {basis} | delivery unknown", direction="outbound", **common, **item)
        status(f"Linux tracing stopped | {attempts()} attempts", final=True)
    except engine.Unavailable as exc:
        if ready:
            status("Linux tracing interrupted", failed=True)
        monitor.send("GAP", "Monitor", f"{exc} | no settings changed", missing_flows=None,
                     interval=intervals.number, last_heartbeat=intervals.last)
        raise
