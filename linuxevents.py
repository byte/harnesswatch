"""Explicit Linux event mode. Consume only the fixed metadata-only helper."""
from contextlib import contextmanager
import datetime as dt
import ipaddress
import os
from pathlib import Path
import select
import stat
import subprocess
import time

import engine
from flows import scoped_peer


HELPER = Path("/usr/libexec/harnesswatch-events")
APPS = {1: "Claude", 2: "Codex", 3: "Amp", 4: "Antigravity", 5: "OpenCode"}
METHOD = "Linux kernel executable name"


def coverage(observed=(), ready=False):
    caps = engine.capabilities("events", observed, ready, diagnostics=False)
    def cell(status, reason):
        return dict(status=status, reason=reason)

    caps["collector"] = cell("verified" if ready else "untested", "Linux TCP and UDP tracing hooks")
    for key, reason in (("owner", "current user and net namespace, executable basename only"),
                        ("direction", "outbound attempts, delivery unknown")):
        caps[key] = cell("verified" if observed else "untested", reason)
    for proto in ("tcp4", "tcp6", "udp4", "udp6"):
        caps[proto] = cell("verified" if proto in observed else "untested", "target observed at kernel hook")
    for key in ("open", "close", "bytes"):
        caps[key] = cell("unavailable", "attempts only, no socket inventory or counters")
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


def target(parts, include_local):
    app, pid, start, inode, stamp, version, proto, local, port = map(int, parts[1:-1])
    ip = ipaddress.ip_address(parts[-1])
    delay = time.monotonic_ns() - stamp
    if (ip.version != version or not 0 < local <= 65535 or not 0 < port <= 65535
            or min(pid, start, inode, stamp) <= 0 or delay < 0):
        raise ValueError
    name = APPS[app]
    transport = {6: "tcp", 17: "udp"}[proto]
    peer = scoped_peer(str(ip), port, include_local)
    if peer:
        when = dt.datetime.now(dt.timezone.utc) - dt.timedelta(microseconds=delay // 1000)
        return dict(kind="target", app=name, lifetime=(pid, start, inode),
                    at=when.isoformat(), kernel_delay_ms=delay // 1_000_000,
                    protocol=transport + str(ipaddress.ip_address(peer[0]).version),
                    ip=peer[0], port=port, local_port=local if include_local else None)


def feed(proc, seconds, stopping, include_local):
    ready = ended = False
    stop_at = None
    pending = b""
    losses = [0, 0]
    deadline = time.monotonic() + 5
    try:
        while True:
            now = time.monotonic()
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
            *lines, pending = (pending + block).split(b"\n")
            if len(pending) > 256:
                raise ValueError
            for raw in lines:
                if ended or not raw or len(raw) > 256:
                    raise ValueError
                parts = raw.decode("ascii").split()
                if not ready:
                    if raw != b"R":
                        raise ValueError
                    ready = True
                    now = time.monotonic()
                    stop_at = now + seconds if seconds else None
                    deadline = now + 4
                    yield dict(kind="ready")
                elif parts[0] == "P" and len(parts) == 3:
                    if not proc.stdin.closed:
                        deadline = time.monotonic() + 4
                    for i, reason in enumerate(("Linux ring overflow", "Linux target incomplete")):
                        total = int(parts[i + 1])
                        if total < losses[i]:
                            raise ValueError
                        if total > losses[i]:
                            yield dict(kind="gap", reason=reason, count=total - losses[i])
                            losses[i] = total
                    yield dict(kind="pulse")
                elif parts[0] == "E":
                    item = target(parts, include_local)
                    if item:
                        yield item
                elif raw == b"END" and proc.stdin.closed:
                    ended = True
                else:
                    raise ValueError
    except (KeyError, ValueError, OverflowError, IndexError, OSError, subprocess.TimeoutExpired):
        raise engine.Unavailable("Invalid or interrupted Linux event stream") from None


def probe():
    try:
        with helper() as proc:
            for _ in feed(proc, 0, lambda: True, False):
                pass
        for name, cell in coverage(ready=True).items():
            print(f"{name:<19} {cell['status']:<14} {cell['reason']}")
        print("Attached and detached only. No traffic generated. Delivery untested.")
        return 0
    except engine.Unavailable as exc:
        print(exc, "| no settings changed")
        return 1


def watch(monitor, seconds):
    ready = delayed = False
    observed = set()
    processes = {}
    last = time.monotonic()

    def status(message):
        monitor.send("STATUS", "Monitor", message, coverage=coverage(observed, ready),
                     losses=dict(monitor.losses), targets=monitor.observations)

    try:
        with helper() as proc, engine.interrupts(lambda: ready) as stopping, engine.buffered(
                feed(proc, seconds, stopping, monitor.include_local), timeout=6) as stream:
            for item in stream:
                kind = item.pop("kind")
                if kind == "ready":
                    ready = True
                    status("LIVE events | Linux outbound attempts | executable name only"
                           " | current user and network namespace | no bytes, payloads or delivery proof")
                elif kind == "pulse":
                    if time.monotonic() - last >= 30:
                        last = time.monotonic()
                        status(f"Linux tracing active | {monitor.observations} attempts")
                elif kind == "gap":
                    monitor.loss(item["reason"], item["count"])
                elif kind in ("lag", "caught_up"):
                    slow = kind == "lag"
                    monitor.send("GAP" if slow else "RECOVER", "Monitor",
                                 "Output delayed" if slow else "Output caught up",
                                 queue_delay_ms=round(1000 * item["seconds"]))
                elif kind == "target":
                    if (item["kernel_delay_ms"] > 500) != delayed:
                        delayed = not delayed
                        monitor.send("GAP" if delayed else "RECOVER", "Monitor",
                                     "Linux delivery over 500 ms" if delayed else "Linux delivery caught up",
                                     kernel_delay_ms=item["kernel_delay_ms"])
                    app = item.pop("app")
                    lifetime = item.pop("lifetime")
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
                    monitor.targets[app] += 1
                    if lifetime not in processes:
                        if len(processes) >= 4096:
                            processes.pop(next(iter(processes)))
                        processes[lifetime] = monitor.observations
                    owner = dict(component="Linux event candidate", confidence="name-only", method=METHOD,
                                 process=processes[lifetime], lifetime="process start and executable inode",
                                 user_scope="current user", role="candidate")
                    action = "connect" if proto.startswith("tcp") else "send"
                    monitor.send("TARGET", app, f"{change}{proto} {action} attempt to {ip} port {port}"
                                 " | name only | delivery unknown", subject=owner, direction="outbound",
                                 outcome="unknown", time_basis="Linux monotonic estimate", **item)
        status(f"Linux tracing stopped | {monitor.observations} attempts")
    except engine.Unavailable as exc:
        monitor.send("GAP", "Monitor", f"{exc} | no settings changed", missing_flows=None)
        raise
